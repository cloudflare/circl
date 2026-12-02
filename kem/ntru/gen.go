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
	Name string
	Pkg  string
	N    int
	LogQ int
	HPS  bool
}

var (
	Instances = []Instance{
		{Name: "NTRU-HPS-2048-677", Pkg: "ntruhps2048677", N: 677, LogQ: 11, HPS: true},
		{Name: "NTRU-HPS-4096-821", Pkg: "ntruhps4096821", N: 821, LogQ: 12, HPS: true},
		{Name: "NTRU-HPS-4096-1229", Pkg: "ntruhps40961229", N: 1229, LogQ: 12, HPS: true},
		{Name: "NTRU-HRSS-701", Pkg: "ntruhrss701", N: 701, LogQ: 13, HPS: false},
		{Name: "NTRU-HRSS-1373", Pkg: "ntruhrss1373", N: 1373, LogQ: 14, HPS: false},
	}
	TemplateWarning = "// Code generated from"
	Master          = "ntruhps2048677"
)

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

	// Formating output code
	code, err := format.Source(buf.Bytes())
	if err != nil {
		panic(fmt.Sprintf("error formating code from %s: %v", templatePath, err))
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
		generateFile(tl, templatePath, path.Join(mode.Pkg, "internal", "params.go"), mode)
	}
}

// Generates instance/ntru.go from templates/pkg.templ.go
func generatePackageFiles() {
	const templatePath = "templates/pkg.templ.go"
	tl, err := template.ParseFiles(templatePath)
	if err != nil {
		panic(err)
	}

	for _, mode := range Instances {
		generateFile(tl, templatePath, path.Join(mode.Pkg, "ntru.go"), mode)
	}
}

// Copies ntruhps2048677 internal source files to other modes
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
		if mode.Pkg == Master {
			continue
		}

		dir := path.Join(mode.Pkg, "internal")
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
