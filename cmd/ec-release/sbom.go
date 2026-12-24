package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/sbom"
)

// buildSBOM puts Syft's scans together into the release's bill of materials
// (ADR 0038). It is run by scripts/sbom.sh.
func buildSBOM(args []string) error {
	r := sbom.Release{Built: time.Now(), Modules: map[string]string{}}
	fs := flag.NewFlagSet("sbom", flag.ExitOnError)
	fs.StringVar(&r.Version, "version", "", "the release's version, for example v2026.12.24")
	fs.StringVar(&r.Commit, "commit", "", "the commit the release is built from")
	out := fs.String("out", "", "the file to write")
	fs.Func("part", "`name=scan`: a part of the release and Syft's scan of it", func(s string) error {
		f, err := fields(s, 2)
		if err != nil {
			return err
		}
		return addPart(&r, sbom.Component{Type: "application", Name: f[0]}, f[1])
	})
	fs.Func("container", "`reference=imageID=scan`: a container image and Syft's scan of it", func(s string) error {
		f, err := fields(s, 3)
		if err != nil {
			return err
		}
		c, err := sbom.Container(f[0], f[1])
		if err != nil {
			return err
		}
		return addPart(&r, c, f[2])
	})
	fs.Func("component", "`name=version=purl`: a component that no scan recognises", func(s string) error {
		f, err := fields(s, 3)
		if err != nil {
			return err
		}
		r.Extra = append(r.Extra, sbom.Component{Type: "application", Name: f[0], Version: f[1], PURL: f[2]})
		return nil
	})
	fs.Func("module", "`module=version`: the version a Go module is built from", func(s string) error {
		f, err := fields(s, 2)
		if err != nil {
			return err
		}
		r.Modules[f[0]] = f[1]
		return nil
	})
	_ = fs.Parse(args)
	if *out == "" || fs.NArg() != 0 {
		return errors.New("give -out and only flags")
	}
	b, err := sbom.Build(r)
	if err != nil {
		return err
	}
	j, err := json.MarshalIndent(b, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(j, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: %d components in %d parts\n", *out, len(b.Components), len(r.Parts))
	return nil
}

// fields splits a flag's value at = into n parts, none of them empty. The last
// one may contain =.
func fields(s string, n int) ([]string, error) {
	f := strings.SplitN(s, "=", n)
	if len(f) != n {
		return nil, fmt.Errorf("expected %d values separated by =", n)
	}
	for _, v := range f {
		if v == "" {
			return nil, errors.New("a value is empty")
		}
	}
	return f, nil
}

func addPart(r *sbom.Release, c sbom.Component, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	p := sbom.Part{Component: c}
	if err := json.Unmarshal(b, &p.BOM); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	r.Parts = append(r.Parts, p)
	return nil
}
