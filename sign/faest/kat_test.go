package faest

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/cloudflare/circl/internal/nist"
	"github.com/cloudflare/circl/internal/test"
)

// drbgReader reads from the deterministic random bit generator of the NIST
// known-answer tests. Each call of Read is one call of randombytes.
type drbgReader struct{ g *nist.DRBG }

func (r drbgReader) Read(b []byte) (int, error) {
	r.g.Fill(b)
	return len(b), nil
}

// TestKAT generates the NIST known-answer response file of each parameter
// set, as PQCgenKAT_sign does, and compares its SHA-256 with that of the file
// distributed with the Rust implementation of the FAEST team
// (https://github.com/ait-crypto/faest-rs at commit 0cc2680, which implements
// version 3 of the specification). By default it checks the first entry of
// each file, and with the -long flag all 100 entries. The test covers key
// generation and signing.
func TestKAT(t *testing.T) {
	// For each parameter set: the digest of tests/data/reduced_PQCsignKAT_*.rsp,
	// which holds the first entry, and of tests/data/PQCsignKAT_*.rsp.
	kats := map[ID][2]string{
		FAEST_128s: {
			"1730db81bd07d1811ec88ff28d3bc9f2d583ba7cd99462e68a4a58ff183f0691",
			"04423aa7096a9f0fbcbbce0358508716ba8f6a53983e9623ad363abd4fbe44a7",
		},
		FAEST_128f: {
			"8803349b69a4d62ec594c9ad2387742f17c390f60cb7f291e07dcb88b525ce7d",
			"e1e5750bf66583eb81c0ca10d5c9535dca91277375da85ae46e7d11380da135e",
		},
		FAEST_192s: {
			"d1874fe5d82f1e603872b1e342c92075ad9d20ae9984e76efd28cb36af24393e",
			"6e6fdd843e97b10a4ddb0640483dff5b8444ecc6d2fa1950535da1733a5a6a38",
		},
		FAEST_192f: {
			"7da405a79d46c919a4f1a10330bd8d03399de2a52302c12109a957cbce9d27d8",
			"cdda118527c8623e616912cb29b0cc2f7d40fd7c6efb0aeb0c4c1f8ba89265ca",
		},
		FAEST_256s: {
			"19bc1d1ea85627b7c3609968e76682ac0619263283926586097bed73fc7022a3",
			"d5787d6c0988afb34c6aa0af480cb4b16f6ddbb342caa1faf21336970626d11f",
		},
		FAEST_256f: {
			"c9d52db253b83c4132701d5b2344e9234a4487acedf5d2546d703f95cdf81c5a",
			"f95973d47dea2bc4c2d2b7ac782828ec1529cbd8d89e5ff8093e5c44c039c549",
		},
		FAEST_EM_128s: {
			"8079b60e7a0ab3222d6efd2970d6e506e393804fc329ecd24413279294ea8cd8",
			"de3dee1afaa84cca719801fad1b259540fd3cb97525c5bdc4826f989fb34f1c8",
		},
		FAEST_EM_128f: {
			"f768c3b0d9fd7f52d90611e27aae5941f715702960ba761f6336f2d8cabe8203",
			"7bd5faedf89ac598991906eaa8445009e4c5d97cc8b1ac489e2478bac77d7df0",
		},
		FAEST_EM_192s: {
			"f4516d978879f71e718af6f0bb98b143d91c83960c21afba7aadb7bc911383a4",
			"a17ac1e575558b1d0b97efff9d9f323e0071c221f8bea6afdd5369574bd26e68",
		},
		FAEST_EM_192f: {
			"9b53637e3c43e50de9c49d84d081d65286fd63612d002fde88e2be0cc51a8b96",
			"68d3a479085111b40d896ddec136dd0b731b0a6eeb95487ef38ec31955ae75de",
		},
		FAEST_EM_256s: {
			"2967633de3ba824608cf241d5a2f238030a806d961f6651e71c3f3bd6e546111",
			"53e9436da42d7602060df34593e3c48b6532e99c280804c042d51d7d24c776f5",
		},
		FAEST_EM_256f: {
			"4c07b3639abd0f1e631d0c175933fc51b5d34ebd321c61f85342e0cf92ca4a89",
			"dd72f934fde66a84c17930391541a726c162026135626d5ccfd75f1606f7b29f",
		},
	}
	for id := FAEST_128s; id < _MaxParams; id++ {
		t.Run(id.String(), func(t *testing.T) {
			t.Parallel()
			count, want := 1, kats[id][0]
			if *runLong {
				count, want = 100, kats[id][1]
			}

			var seed [48]byte
			for i := range seed {
				seed[i] = byte(i)
			}
			master := nist.NewDRBG(&seed)
			h := sha256.New()
			name := strings.ToLower(strings.ReplaceAll(id.String(), "-", "_"))
			_, _ = fmt.Fprintf(h, "# %s\n\n", name)

			for i := 0; i < count; i++ {
				msg := make([]byte, 33*(i+1))
				master.Fill(seed[:])
				master.Fill(msg)

				g := nist.NewDRBG(&seed)
				rnd := drbgReader{&g}
				pub, priv, err := GenerateKey(rnd, id)
				test.CheckNoErr(t, err, "generating key")
				sig, err := SignRandomized(&priv, rnd, msg)
				test.CheckNoErr(t, err, "signing")
				if !Verify(&pub, msg, sig) {
					t.Fatalf("signature %d rejected", i)
				}
				pk, err := pub.MarshalBinary()
				test.CheckNoErr(t, err, "marshaling public key")
				sk, err := priv.MarshalBinary()
				test.CheckNoErr(t, err, "marshaling private key")

				_, _ = fmt.Fprintf(h, "count = %d\nseed = %X\nmlen = %d\nmsg = %X\n", i, seed, len(msg), msg)
				_, _ = fmt.Fprintf(h, "pk = %X\nsk = %X\nsmlen = %d\nsm = %X%X\n", pk, sk, len(msg)+len(sig), msg, sig)
				// The complete file has an empty line after each entry, and
				// the reduced one does not.
				if count > 1 {
					_, _ = fmt.Fprintln(h)
				}
			}
			if got := fmt.Sprintf("%x", h.Sum(nil)); got != want {
				test.ReportError(t, got, want, count)
			}
		})
	}
}
