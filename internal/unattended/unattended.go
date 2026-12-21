// Package unattended has the parts shared with clbi/unattended-installer
// (ADR 0030), which makes USB sticks that install Windows: the answer file, the
// list of programs to choose from, and the script that installs them with
// winget. The files are copied from a pinned version with
// "make unattended-installer"; change them there, not here.
package unattended

import (
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

//go:embed autounattend.template.xml
var answerTemplate string

//go:embed windows-apps.json
var catalogJSON []byte

// InstallApps is Install-Apps.ps1. With -MachineWide it installs the apps for
// all users and runs as SYSTEM.
//
//go:embed Install-Apps.ps1
var InstallApps string

// App is a program in the catalog.
type App struct {
	ID       string `json:"id"` // the winget id
	Name     string `json:"name"`
	Category string `json:"category"`
	// Scope is machine, or user for programs that winget can only install for
	// the signed-in user.
	Scope string `json:"scope"`
}

// Catalog is the programs that can be installed for all users of a computer,
// grouped by category.
var Catalog = sync.OnceValue(func() []App {
	var c struct {
		Apps []App `json:"apps"`
	}
	if err := json.Unmarshal(catalogJSON, &c); err != nil {
		panic("windows-apps.json: " + err.Error())
	}
	var out []App
	for _, a := range c.Apps {
		if a.Scope == "machine" {
			out = append(out, a)
		}
	}
	return out
})

var appID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// ValidAppID says whether id can be a winget id.
func ValidAppID(id string) bool { return appID.MatchString(id) }

// Values are what the answer file is filled in with: string, bool, int, or a
// []Values for the lists.
type Values map[string]any

// AnswerFile fills in the answer file.
func AnswerFile(v Values) ([]byte, error) { return expand(answerTemplate, v) }

var (
	blockStart = regexp.MustCompile(`^\s*\{\{#(if|unless|each) (\w+)\}\}\s*$`)
	anyStart   = regexp.MustCompile(`^\s*\{\{#`)
	anyEnd     = regexp.MustCompile(`^\s*\{\{/`)
	field      = regexp.MustCompile(`\{\{(.*?)\}\}`)
)

// expand does what Expand-AnswerTemplate in unattended-installer does, where
// the syntax is described.
func expand(tmpl string, v Values) ([]byte, error) {
	var b strings.Builder
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(tmpl, "\r\n", "\n"), "\n"), "\n")
	if err := expandLines(&b, lines, v); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func expandLines(b *strings.Builder, lines []string, v Values) error {
	for i := 0; i < len(lines); i++ {
		m := blockStart.FindStringSubmatch(lines[i])
		if m == nil {
			if err := expandFields(b, lines[i], v); err != nil {
				return err
			}
			continue
		}
		kind, name := m[1], m[2]
		val, ok := v[name]
		if !ok {
			return fmt.Errorf("the answer file uses the unknown value %q", name)
		}
		start := i + 1
		for depth := 1; depth > 0; {
			i++
			switch {
			case i >= len(lines):
				return fmt.Errorf("the answer file has no end for {{#%s %s}}", kind, name)
			case anyStart.MatchString(lines[i]):
				depth++
			case anyEnd.MatchString(lines[i]):
				depth--
			}
		}
		body := lines[start:i]
		if kind == "each" {
			items, ok := val.([]Values)
			if !ok {
				return fmt.Errorf("the answer file: %s is not a list", name)
			}
			for _, item := range items {
				scope := Values{}
				for k, x := range v {
					scope[k] = x
				}
				for k, x := range item {
					scope[k] = x
				}
				if err := expandLines(b, body, scope); err != nil {
					return err
				}
			}
		} else if isSet(val) == (kind == "if") {
			if err := expandLines(b, body, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func expandFields(b *strings.Builder, line string, v Values) error {
	last := 0
	for _, m := range field.FindAllStringSubmatchIndex(line, -1) {
		val, ok := v[line[m[2]:m[3]]]
		if !ok {
			return fmt.Errorf("the answer file uses the unknown value %q", line[m[2]:m[3]])
		}
		b.WriteString(line[last:m[0]])
		if err := xml.EscapeText(b, []byte(fmt.Sprint(val))); err != nil {
			return err
		}
		last = m[1]
	}
	b.WriteString(line[last:] + "\n")
	return nil
}

func isSet(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int:
		return x != 0
	case string:
		return x != ""
	case []Values:
		return len(x) > 0
	}
	return true
}
