package faest

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"testing"

	"github.com/cloudflare/circl/internal/test"
)

// runLong indicates whether the longer variants of the tests should be run.
var runLong = flag.Bool("long", false, "runs longer tests")

// vectors holds the test vectors of one building block. The files under
// testdata were converted from the test vectors of the FAEST reference
// implementation (https://github.com/faest-sign/faest-ref, tests/*_tvs.hpp,
// tag nist-submission-v3.1.1), which implements version 3.0 of the
// specification. Keys have the form "namespace.name".
type vectors map[string]json.RawMessage

func readVectors(t testing.TB, name string) vectors {
	t.Helper()
	raw, err := test.ReadGzip("testdata/" + name + ".json.gz")
	test.CheckNoErr(t, err, "reading test vectors")
	v := make(vectors)
	test.CheckNoErr(t, json.Unmarshal(raw, &v), "parsing test vectors")
	return v
}

func (v vectors) get(t testing.TB, key string, out interface{}) {
	t.Helper()
	raw, ok := v[key]
	if !ok {
		t.Fatalf("test vector %q not found", key)
	}
	test.CheckNoErr(t, json.Unmarshal(raw, out), "decoding test vector "+key)
}

func (v vectors) bytes(t testing.TB, key string) []byte {
	t.Helper()
	var s string
	v.get(t, key, &s)
	b, err := hex.DecodeString(s)
	test.CheckNoErr(t, err, "decoding test vector "+key)
	return b
}

func (v vectors) byteList(t testing.TB, key string) [][]byte {
	t.Helper()
	var l []string
	v.get(t, key, &l)
	out := make([][]byte, len(l))
	for i := range l {
		b, err := hex.DecodeString(l[i])
		test.CheckNoErr(t, err, "decoding test vector "+key)
		out[i] = b
	}
	return out
}

func (v vectors) int(t testing.TB, key string) int {
	t.Helper()
	var n int
	v.get(t, key, &n)
	return n
}

func (v vectors) ints(t testing.TB, key string) []int {
	t.Helper()
	var n []int
	v.get(t, key, &n)
	return n
}
