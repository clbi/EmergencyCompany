package miljo

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

// Validera tries a JSON value against Schema and gives all errors, with where in
// the file they are. It handles the part of JSON Schema that the schema uses:
// type, const, enum, properties, required, additionalProperties, items,
// pattern, minLength, minimum, maximum and $ref within the file.
func Validera(v any) []string {
	root := schemaRoot()
	var errs []string
	validate(root, root, v, "", &errs)
	return errs
}

var (
	schemaOnce sync.Once
	schemaDoc  map[string]any
)

func schemaRoot() map[string]any {
	schemaOnce.Do(func() {
		if err := json.Unmarshal(Schema, &schemaDoc); err != nil {
			panic("foretaget.schema.json: " + err.Error())
		}
	})
	return schemaDoc
}

var patterns sync.Map // string -> *regexp.Regexp

func validate(root, s map[string]any, v any, path string, errs *[]string) {
	where := path
	if where == "" {
		where = "the file"
	}
	fail := func(format string, args ...any) {
		*errs = append(*errs, where+": "+fmt.Sprintf(format, args...))
	}
	if ref, ok := s["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/$defs/")
		defs, _ := root["$defs"].(map[string]any)
		def, ok := defs[name].(map[string]any)
		if !ok {
			fail("unknown reference %s in the schema", ref)
			return
		}
		validate(root, def, v, path, errs)
		return
	}
	if c, ok := s["const"]; ok && !sameValue(c, v) {
		fail("must be %v", c)
		return
	}
	if e, ok := s["enum"].([]any); ok {
		if !slices.ContainsFunc(e, func(x any) bool { return sameValue(x, v) }) {
			var alt []string
			for _, x := range e {
				alt = append(alt, fmt.Sprint(x))
			}
			fail("must be one of %s", strings.Join(alt, ", "))
			return
		}
	}
	if t, ok := s["type"].(string); ok && !hasType(v, t) {
		fail("must be %s", typeName(t))
		return
	}
	switch x := v.(type) {
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		for _, r := range asStrings(s["required"]) {
			if _, ok := x[r]; !ok {
				fail("%s is missing", r)
			}
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := k
			if path != "" {
				p = path + "." + k
			}
			ps, ok := props[k].(map[string]any)
			if !ok {
				if ap, ok := s["additionalProperties"].(bool); ok && !ap {
					*errs = append(*errs, p+": unknown field")
				}
				continue
			}
			validate(root, ps, x[k], p, errs)
		}
	case []any:
		if items, ok := s["items"].(map[string]any); ok {
			for i, it := range x {
				validate(root, items, it, fmt.Sprintf("%s[%d]", path, i), errs)
			}
		}
	case string:
		if n, ok := number(s["minLength"]); ok && float64(len([]rune(x))) < n {
			fail("must not be empty")
		}
		if p, ok := s["pattern"].(string); ok {
			re, _ := patterns.Load(p)
			if re == nil {
				re = regexp.MustCompile(p)
				patterns.Store(p, re)
			}
			if !re.(*regexp.Regexp).MatchString(x) {
				fail("%q has the wrong format", x)
			}
		}
	case json.Number:
		f, _ := x.Float64()
		if n, ok := number(s["minimum"]); ok && f < n {
			fail("must not be less than %v", n)
		}
		if n, ok := number(s["maximum"]); ok && f > n {
			fail("must not be greater than %v", n)
		}
	}
}

func hasType(v any, t string) bool {
	switch t {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "integer":
		n, ok := v.(json.Number)
		if !ok {
			return false
		}
		_, err := n.Int64()
		return err == nil
	case "number":
		_, ok := v.(json.Number)
		return ok
	}
	return true
}

func typeName(t string) string {
	switch t {
	case "object":
		return "an object with fields"
	case "array":
		return "a list"
	case "string":
		return "a text"
	case "boolean":
		return "true or false"
	case "integer":
		return "an integer"
	}
	return t
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

func sameValue(a, b any) bool {
	if fa, ok := number(a); ok {
		fb, ok := number(b)
		return ok && fa == fb
	}
	return a == b
}

func asStrings(v any) []string {
	xs, _ := v.([]any)
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// FastaSokvagar gives the fields that the schema marks with x-fast.
func FastaSokvagar() []string {
	root := schemaRoot()
	var out []string
	var walk func(s map[string]any, path string)
	walk = func(s map[string]any, path string) {
		if f, _ := s["x-fast"].(bool); f {
			out = append(out, path)
		}
		props, _ := s["properties"].(map[string]any)
		for k, p := range props {
			if ps, ok := p.(map[string]any); ok {
				np := k
				if path != "" {
					np = path + "." + k
				}
				walk(ps, np)
			}
		}
	}
	walk(root, "")
	sort.Strings(out)
	return out
}
