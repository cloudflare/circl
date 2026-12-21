package faest

// dZK is the maximal degree of the QuickSilver constraints.
const dZK = 7

// nMask is the number of GF(2^λ) VOLE masks: dZK-1 for the zero-knowledge
// check and four for the VOLE consistency check.
const nMask = dZK + 3

// params holds a parameter set (specification v3.0, Tables 3.1 to 3.3).
type params struct {
	name string

	// Main parameters.
	lambda   int    // security parameter λ in bits
	f        *field // GF(2^λ)
	em       bool   // Even-Mansour variant (FAEST-EM)
	tau      int    // number of small VOLE instances
	wGrind   int    // number of challenge bits that must be zero
	tOpen    int    // maximal number of nodes in a GGM tree opening
	nLeafCom int    // number of λ-bit blocks in a leaf commitment
	nMult    int    // number of AND gates of the CRT multiplication

	// Parameters of the one-way function.
	nk     int // key size in 32-bit words
	nst    int // block size in 32-bit words
	beta   int // number of blocks
	rounds int // number of rounds R
	ske    int // number of S-boxes in the key schedule
	senc   int // number of S-boxes in one encryption
	lke    int // witness bits for the key schedule
	lenc   int // witness bits for one encryption
	l      int // witness length ℓ in bits
	c      int // number of constraints C

	// Parameters of the vector commitment and of the small VOLE instances
	// (Table 5.1). The first tau1 instances have k-bit indices and the
	// remaining tau0 have (k-1)-bit indices, so that all indices together
	// make up the λ-wGrind challenge bits that are not fixed by grinding.
	tau1   int // number of instances with 2^k leaves
	tau0   int // number of instances with 2^(k-1) leaves
	k      int // bit length of the larger instances
	d0     int // largest index bit length: the rows of one CRT mask block
	leaves int // number of leaves L of the GGM tree
	lHat   int // length of the small VOLEs in bits: ℓ plus the mask rows
}

func newParams(name string, lambda int, em bool, tau, wGrind, tOpen, nMult int) *params {
	p := &params{
		name: name, lambda: lambda, em: em,
		tau: tau, wGrind: wGrind, tOpen: tOpen, nMult: nMult,
	}
	switch lambda {
	case 128:
		p.f = field128
	case 192:
		p.f = field192
	default:
		p.f = field256
	}

	p.nk = lambda / 32
	if em {
		p.nLeafCom = 2
		p.nst = p.nk
		p.beta = 1
		p.ske = 0
	} else {
		p.nLeafCom = 3
		p.nst = 4
		p.beta = (lambda + 127) / 128
		// The key schedule applies the S-box to one word out of every Nk,
		// and for 256-bit keys to one more in between.
		p.ske = map[int]int{128: 40, 192: 32, 256: 52}[lambda]
	}
	p.rounds = max(p.nk, p.nst) + 6
	p.senc = 4 * p.nst * p.rounds
	p.lke = lambda + 8*p.ske
	p.lenc = (p.rounds/2 - 1) * 32 * p.nst
	p.l = p.lke + p.beta*p.lenc
	p.c = p.l + 2*p.ske + p.beta*p.senc/2 + 1

	nDelta := lambda - wGrind
	p.tau1 = nDelta % tau
	p.tau0 = tau - p.tau1
	p.k = nDelta/tau + 1
	p.d0 = p.depth(0)
	p.leaves = p.tau1<<p.k + p.tau0<<(p.k-1)
	p.lHat = p.l + nMask*p.d0
	return p
}

// lambdaBytes returns the size of a λ-bit string in bytes.
func (p *params) lambdaBytes() int { return p.lambda / 8 }

// owfInSize returns the size in bytes of the public input x of the one-way
// function, which is one cipher block.
func (p *params) owfInSize() int { return 4 * p.nst }

// owfOutSize returns the size in bytes of the public output y of the one-way
// function.
func (p *params) owfOutSize() int { return p.beta * 4 * p.nst }

// depth returns d_i, the bit length of the hidden index of the i-th small
// VOLE instance. The instance has 2^d_i leaves.
func (p *params) depth(i int) int {
	if i < p.tau1 {
		return p.k
	}
	return p.k - 1
}

// leafOffset returns the number of leaves of the instances before the i-th.
func (p *params) leafOffset(i int) int {
	if i <= p.tau1 {
		return i << p.k
	}
	return p.tau1<<p.k + (i-p.tau1)<<(p.k-1)
}

// comSize returns the size in bytes of a leaf commitment.
func (p *params) comSize() int { return p.nLeafCom * p.lambdaBytes() }

// openingSize returns the size in bytes of the opening of the vector
// commitment: one leaf commitment per instance and at most tOpen tree nodes.
func (p *params) openingSize() int { return p.tau*p.comSize() + p.tOpen*p.lambdaBytes() }

var (
	faest128s = newParams("FAEST-128s", 128, false, 11, 7, 102, 312)
	faest128f = newParams("FAEST-128f", 128, false, 17, 8, 108, 312)
	faest192s = newParams("FAEST-192s", 192, false, 16, 12, 162, 504)
	faest192f = newParams("FAEST-192f", 192, false, 24, 8, 163, 504)
	faest256s = newParams("FAEST-256s", 256, false, 22, 6, 225, 696)
	faest256f = newParams("FAEST-256f", 256, false, 33, 8, 229, 704)

	faestEM128s = newParams("FAEST-EM-128s", 128, true, 11, 7, 103, 312)
	faestEM128f = newParams("FAEST-EM-128f", 128, true, 17, 8, 105, 312)
	faestEM192s = newParams("FAEST-EM-192s", 192, true, 16, 8, 162, 504)
	faestEM192f = newParams("FAEST-EM-192f", 192, true, 25, 8, 171, 504)
	faestEM256s = newParams("FAEST-EM-256s", 256, true, 22, 6, 218, 696)
	faestEM256f = newParams("FAEST-EM-256f", 256, true, 33, 8, 229, 704)

	allParams = []*params{
		faest128s, faest128f, faest192s, faest192f, faest256s, faest256f,
		faestEM128s, faestEM128f, faestEM192s, faestEM192f, faestEM256s, faestEM256f,
	}
)
