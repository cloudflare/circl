//go:build ignore
// +build ignore

// Autogenerates wrappers from templates to prevent too much duplicated code
// between the code for different modes.
package main

import (
	"bytes"
	"fmt"
	"go/format"
	"os"
	"path"
	"strings"
	"text/template"
)

type Instance struct {
	Name         string
	LPR          bool
	P            int
	Q            int
	W            int
	RoundedBytes int
	RqBytes      int
	Tau0         int
	Tau1         int
	Tau2         int
	Tau3         int
}

func (m Instance) Pkg() string {
	return m.Name
}

// size holds the parameters of one size from the reference params.h. RqBytes
// is used by sntrup only, and the Tau constants by ntrulpr only.
type size struct {
	P, Q, RoundedBytes, RqBytes, WSntrup, WLPR, Tau0, Tau1, Tau2, Tau3 int
}

var (
	sizes = []size{
		{653, 4621, 865, 994, 288, 252, 2175, 113, 2031, 290},
		{761, 4591, 1007, 1158, 286, 250, 2156, 114, 2007, 287},
		{857, 5167, 1152, 1322, 322, 281, 2433, 101, 2265, 324},
		{953, 6343, 1317, 1505, 396, 345, 2997, 82, 2798, 400},
		{1013, 7177, 1423, 1623, 448, 392, 3367, 73, 3143, 449},
		{1277, 7879, 1815, 2067, 492, 429, 3724, 66, 3469, 496},
	}
	Instances       = instances()
	Master          = "sntrup761"
	TemplateWarning = "// Code generated from"
)

func instances() []Instance {
	var ret []Instance
	for _, lpr := range []bool{false, true} {
		for _, s := range sizes {
			prefix, w := "sntrup", s.WSntrup
			if lpr {
				prefix, w = "ntrulpr", s.WLPR
			}
			ret = append(ret, Instance{
				Name:         fmt.Sprintf("%s%d", prefix, s.P),
				LPR:          lpr,
				P:            s.P,
				Q:            s.Q,
				W:            w,
				RoundedBytes: s.RoundedBytes,
				RqBytes:      s.RqBytes,
				Tau0:         s.Tau0,
				Tau1:         s.Tau1,
				Tau2:         s.Tau2,
				Tau3:         s.Tau3,
			})
		}
	}
	return ret
}

func main() {
	for _, mode := range Instances {
		err := os.MkdirAll(path.Join(mode.Pkg(), "internal"), 0o755)
		if err != nil {
			panic(err)
		}
	}
	generatePackageFiles()
	generateParamsFiles()
	generateSourceFiles()
}

// executeTemplate runs the template on mode, formats the result, and strips
// everything before the template warning.
func executeTemplate(tl *template.Template, mode Instance) []byte {
	buf := new(bytes.Buffer)
	err := tl.Execute(buf, mode)
	if err != nil {
		panic(err)
	}

	code, err := format.Source(buf.Bytes())
	if err != nil {
		panic(fmt.Sprintf("error formatting code: %v", err))
	}

	res := string(code)
	offset := strings.Index(res, TemplateWarning)
	if offset == -1 {
		panic(fmt.Sprintf("Missing template warning in %s", tl.Name()))
	}
	return []byte(res[offset:])
}

// Generates instance/internal/params.go from templates/params.templ.go
func generateParamsFiles() {
	tl, err := template.ParseFiles("templates/params.templ.go")
	if err != nil {
		panic(err)
	}

	for _, mode := range Instances {
		err = os.WriteFile(path.Join(mode.Pkg(), "internal", "params.go"),
			executeTemplate(tl, mode), 0o644)
		if err != nil {
			panic(err)
		}
	}
}

// Generates instance/ntruprime.go from templates/pkg.templ.go
func generatePackageFiles() {
	tl, err := template.ParseFiles("templates/pkg.templ.go")
	if err != nil {
		panic(err)
	}

	for _, mode := range Instances {
		err = os.WriteFile(path.Join(mode.Pkg(), "ntruprime.go"),
			executeTemplate(tl, mode), 0o644)
		if err != nil {
			panic(err)
		}
	}
}

// Copies sntrup761 source files to other modes
func generateSourceFiles() {
	files := make(map[string][]byte)

	// Ignore mode specific files.
	ignored := func(x string) bool {
		return x == "params.go"
	}

	fs, err := os.ReadDir(path.Join(Master, "internal"))
	if err != nil {
		panic(err)
	}

	// Read files
	for _, f := range fs {
		name := f.Name()
		if ignored(name) || f.IsDir() {
			// testdata (e.g. fuzz corpora) is never generated.
			continue
		}
		files[name], err = os.ReadFile(path.Join(Master, "internal", name))
		if err != nil {
			panic(err)
		}
	}

	// Go over modes
	for _, mode := range Instances {
		if mode.Pkg() == Master {
			continue
		}

		fs, err = os.ReadDir(path.Join(mode.Pkg(), "internal"))
		if err != nil {
			panic(err)
		}
		for _, f := range fs {
			name := f.Name()
			fn := path.Join(mode.Pkg(), "internal", name)
			if ignored(name) {
				continue
			}
			if f.IsDir() {
				if name != "testdata" {
					panic(fmt.Sprintf("%s: is a directory", fn))
				}
				continue
			}
			_, ok := files[name]
			if !ok {
				fmt.Printf("Removing superfluous file: %s\n", fn)
				err = os.Remove(fn)
				if err != nil {
					panic(err)
				}
			}
			if f.IsDir() {
				panic(fmt.Sprintf("%s: is a directory", fn))
			}
			if f.Type()&os.ModeSymlink != 0 {
				fmt.Printf("Removing symlink: %s\n", fn)
				err = os.Remove(fn)
				if err != nil {
					panic(err)
				}
			}
		}
		for name, expected := range files {
			fn := path.Join(mode.Pkg(), "internal", name)
			expected = []byte(fmt.Sprintf(
				"%s %s/internal/%s by gen.go\n\n%s",
				TemplateWarning,
				Master,
				name,
				string(expected),
			))
			got, err := os.ReadFile(fn)
			if err == nil {
				if bytes.Equal(got, expected) {
					continue
				}
			}
			fmt.Printf("Updating %s\n", fn)
			err = os.WriteFile(fn, expected, 0o644)
			if err != nil {
				panic(err)
			}
		}
	}
}
