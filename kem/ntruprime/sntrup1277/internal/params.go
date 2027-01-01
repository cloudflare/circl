// Code generated from params.templ.go. DO NOT EDIT.

package internal

// Parameters of sntrup1277, from params.h of the round-3 reference
// implementation. Every parameter is emitted for both variants so that the
// branch not taken on LPR still type-checks.
const (
	// LPR selects NTRU LPRime; otherwise Streamlined NTRU Prime.
	LPR = false

	// P is the degree of the ring Z[x]/(x^P - x - 1).
	P = 1277

	// Q is the prime modulus.
	Q = 7879

	// W is the weight of short polynomials.
	W = 492

	// RoundedBytes is the size of an encoded rounded polynomial.
	RoundedBytes = 1815

	// RqBytes is the size of an encoded polynomial in Rq.
	RqBytes = 2067

	// Tau0, Tau1, Tau2, Tau3 are the NTRU LPRime Top/Right constants.
	Tau0 = 3724
	Tau1 = 66
	Tau2 = 3469
	Tau3 = 496

	// Q12 is (Q-1)/2.
	Q12 = (Q - 1) / 2

	// SmallBytes is the size of an encoded small polynomial.
	SmallBytes = (P + 3) / 4

	// I is the number of bits of an NTRU LPRime input.
	I = 256

	// TopBytes is the size of an encoded Top vector.
	TopBytes = I / 2

	// SeedsBytes is the size of the NTRU LPRime public seed S.
	SeedsBytes = 32

	// HashBytes is the size of the truncated hash outputs.
	HashBytes = 32

	// ConfirmBytes is the size of the confirmation hash in a ciphertext.
	ConfirmBytes = 32

	// InputsBytes is the size of an encoded input.
	InputsBytes = SmallBytes

	// CiphertextsBytes is the size of a ciphertext without its confirmation
	// hash.
	CiphertextsBytes = RoundedBytes

	// SecretKeysBytes is the size of the secret polynomials in a private key.
	SecretKeysBytes = 2 * SmallBytes

	// PublicKeySize is the size of a packed public key.
	PublicKeySize = RqBytes

	// PrivateKeySize is the size of a packed private key.
	PrivateKeySize = SecretKeysBytes + PublicKeySize + InputsBytes + HashBytes

	// CiphertextSize is the size of a ciphertext.
	CiphertextSize = CiphertextsBytes + ConfirmBytes

	// SharedKeySize is the size of a shared key.
	SharedKeySize = 32

	// EncapsulationSeedSize is the size of the encapsulation randomness.
	EncapsulationSeedSize = 4 * P
)
