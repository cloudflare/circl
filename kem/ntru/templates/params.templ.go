// +build ignore
// The previous line (and this one up to the warning below) is removed by the
// template generator.

// Code generated from params.templ.go. DO NOT EDIT.

package internal

const (
	// Name is the name of the package implementing this parameter set.
	Name = "{{.Pkg}}"

	// N is the degree parameter n: polynomials have N coefficients.
	N = {{.N}}

	// LogQ is log2 of the modulus q.
	LogQ = {{.LogQ}}

	// HPS is true for NTRU-HPS and false for NTRU-HRSS parameter sets.
	HPS = {{.HPS}}

	// Q is the modulus q.
	Q = 1 << LogQ

	// Weight is the number of non-zero coefficients of fixed-type
	// polynomials (NTRU-HPS only).
	Weight = Q/8 - 2

	// PackDeg is the number of packed coefficients of a polynomial.
	PackDeg = N - 1

	// PackTrinaryBytes is the size of a packed polynomial in S3.
	PackTrinaryBytes = (PackDeg + 4) / 5

	// SampleIIDBytes is the number of random bytes used by sampleIID.
	SampleIIDBytes = N - 1

	// SampleFTBytes is the number of random bytes used by sampleFixedType.
	SampleFTBytes = (30*(N-1) + 7) / 8

	// SampleFgBytes is the number of random bytes used to sample f and g.
	SampleFgBytes = {{if .HPS}}SampleIIDBytes + SampleFTBytes{{else}}2 * SampleIIDBytes{{end}}

	// SampleRmBytes is the number of random bytes used to sample r and m.
	SampleRmBytes = SampleFgBytes

	// PRFKeyBytes is the size of the PRF key used for implicit rejection.
	PRFKeyBytes = 32

	// OwcpaMsgBytes is the size of a packed OW-CPA message (r, m).
	OwcpaMsgBytes = 2 * PackTrinaryBytes

	// PublicKeySize is the size of a packed public key.
	PublicKeySize = (LogQ*PackDeg + 7) / 8

	// CiphertextSize is the size of a ciphertext.
	CiphertextSize = PublicKeySize

	// OwcpaSecretKeyBytes is the size of a packed OW-CPA private key.
	OwcpaSecretKeyBytes = 2*PackTrinaryBytes + PublicKeySize

	// PrivateKeySize is the size of a packed private key.
	PrivateKeySize = OwcpaSecretKeyBytes + PRFKeyBytes

	// SharedKeySize is the size of the shared key.
	SharedKeySize = 32

	// KeygenRandBytes is the number of random bytes used by NewKeyFromRand.
	KeygenRandBytes = SampleFgBytes + PRFKeyBytes

	// EncapsulationSeedSize is the size of the seed of EncapsulateTo.
	EncapsulationSeedSize = SampleRmBytes
)
