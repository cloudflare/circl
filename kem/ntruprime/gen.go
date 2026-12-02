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

// Instance holds the template inputs of one parameter set. Name is both the
// name of the scheme and of its package.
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

// size holds the parameters of one size from the reference params.h. RqBytes
// is used by sntrup only, and the Tau constants by ntrulpr only.
type size struct {
	P, Q                   int
	RoundedBytes           int
	RqBytes                int
	WSntrup, WLPR          int
	Tau0, Tau1, Tau2, Tau3 int
}

var (
	sizes = []size{
		{P: 653, Q: 4621, RoundedBytes: 865, RqBytes: 994, WSntrup: 288, WLPR: 252, Tau0: 2175, Tau1: 113, Tau2: 2031, Tau3: 290},
		{P: 761, Q: 4591, RoundedBytes: 1007, RqBytes: 1158, WSntrup: 286, WLPR: 250, Tau0: 2156, Tau1: 114, Tau2: 2007, Tau3: 287},
		{P: 857, Q: 5167, RoundedBytes: 1152, RqBytes: 1322, WSntrup: 322, WLPR: 281, Tau0: 2433, Tau1: 101, Tau2: 2265, Tau3: 324},
		{P: 953, Q: 6343, RoundedBytes: 1317, RqBytes: 1505, WSntrup: 396, WLPR: 345, Tau0: 2997, Tau1: 82, Tau2: 2798, Tau3: 400},
		{P: 1013, Q: 7177, RoundedBytes: 1423, RqBytes: 1623, WSntrup: 448, WLPR: 392, Tau0: 3367, Tau1: 73, Tau2: 3143, Tau3: 449},
		{P: 1277, Q: 7879, RoundedBytes: 1815, RqBytes: 2067, WSntrup: 492, WLPR: 429, Tau0: 3724, Tau1: 66, Tau2: 3469, Tau3: 496},
	}
	Instances       = instances()
	Master          = "sntrup761"
	TemplateWarning = "// Code generated from"
)

// instances returns the six sntrup followed by the six ntrulpr parameter sets.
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
	generatePackageFiles()
	generateParamsFiles()
	generateSourceFiles()
}

// Executes the template at templatePath for mode, formats the result and
// writes it to outPath, dropping everything before the template warning.
func generateFile(tl *template.Template, templatePath, outPath string, mode Instance) {
	buf := new(bytes.Buffer)
	err := tl.Execute(buf, mode)
	if err != nil {
		panic(err)
	}

	code, err := format.Source(buf.Bytes())
	if err != nil {
		panic(fmt.Sprintf("error formatting code from %s: %v", templatePath, err))
	}

	res := string(code)
	offset := strings.Index(res, TemplateWarning)
	if offset == -1 {
		panic("Missing template warning in " + templatePath)
	}

	err = os.MkdirAll(path.Dir(outPath), 0o755)
	if err != nil {
		panic(err)
	}
	err = os.WriteFile(outPath, []byte(res[offset:]), 0o644)
	if err != nil {
		panic(err)
	}
}

// Generates instance/internal/params.go from templates/params.templ.go
func generateParamsFiles() {
	const templatePath = "templates/params.templ.go"
	tl, err := template.ParseFiles(templatePath)
	if err != nil {
		panic(err)
	}

	for _, mode := range Instances {
		generateFile(tl, templatePath, path.Join(mode.Name, "internal", "params.go"), mode)
	}
}

// Generates instance/ntruprime.go from templates/pkg.templ.go
func generatePackageFiles() {
	const templatePath = "templates/pkg.templ.go"
	tl, err := template.ParseFiles(templatePath)
	if err != nil {
		panic(err)
	}

	for _, mode := range Instances {
		generateFile(tl, templatePath, path.Join(mode.Name, "ntruprime.go"), mode)
	}
}

// Copies sntrup761 internal source files to other modes
func generateSourceFiles() {
	files := make(map[string][]byte)

	// Ignore mode specific files.
	ignored := func(x string) bool {
		return x == "params.go"
	}

	masterDir := path.Join(Master, "internal")
	fs, err := os.ReadDir(masterDir)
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
		files[name], err = os.ReadFile(path.Join(masterDir, name))
		if err != nil {
			panic(err)
		}
	}

	// Go over modes
	for _, mode := range Instances {
		if mode.Name == Master {
			continue
		}

		dir := path.Join(mode.Name, "internal")
		err = os.MkdirAll(dir, 0o755)
		if err != nil {
			panic(err)
		}

		fs, err = os.ReadDir(dir)
		if err != nil {
			panic(err)
		}
		for _, f := range fs {
			name := f.Name()
			fn := path.Join(dir, name)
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
				continue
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
			fn := path.Join(dir, name)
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
