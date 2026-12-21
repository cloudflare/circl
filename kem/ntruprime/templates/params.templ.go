// +build ignore
// The previous line (and this one up to the warning below) is removed by the
// template generator.

// Code generated from params.templ.go. DO NOT EDIT.

package internal

// Parameters of {{.Name}}, from params.h of the round-3 reference
// implementation. Every parameter is emitted for both variants so that the
// branch not taken on LPR still type-checks.
const (
	// LPR selects NTRU LPRime; otherwise Streamlined NTRU Prime.
	LPR = {{.LPR}}

	// P is the degree of the ring Z[x]/(x^P - x - 1).
	P = {{.P}}

	// Q is the prime modulus.
	Q = {{.Q}}

	// W is the weight of short polynomials.
	W = {{.W}}

	// RoundedBytes is the size of an encoded rounded polynomial.
	RoundedBytes = {{.RoundedBytes}}

	// RqBytes is the size of an encoded polynomial in Rq.
	RqBytes = {{.RqBytes}}

	// Tau0, Tau1, Tau2, Tau3 are the NTRU LPRime Top/Right constants.
	Tau0 = {{.Tau0}}
	Tau1 = {{.Tau1}}
	Tau2 = {{.Tau2}}
	Tau3 = {{.Tau3}}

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
	InputsBytes = {{if .LPR}}32{{else}}SmallBytes{{end}}

	// CiphertextsBytes is the size of a ciphertext without its confirmation
	// hash.
	CiphertextsBytes = RoundedBytes{{if .LPR}} + TopBytes{{end}}

	// SecretKeysBytes is the size of the secret polynomials in a private key.
	SecretKeysBytes = {{if .LPR}}SmallBytes{{else}}2 * SmallBytes{{end}}

	// PublicKeySize is the size of a packed public key.
	PublicKeySize = {{if .LPR}}SeedsBytes + RoundedBytes{{else}}RqBytes{{end}}

	// PrivateKeySize is the size of a packed private key.
	PrivateKeySize = SecretKeysBytes + PublicKeySize + InputsBytes + HashBytes

	// CiphertextSize is the size of a ciphertext.
	CiphertextSize = CiphertextsBytes + ConfirmBytes

	// SharedKeySize is the size of a shared key.
	SharedKeySize = 32

	// EncapsulationSeedSize is the size of the encapsulation randomness.
	EncapsulationSeedSize = {{if .LPR}}32{{else}}4 * P{{end}}
)
