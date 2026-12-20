package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// Varje arbetslast med HostNetwork ska säga vilka portar värdens brandvägg
// ska släppa in (ADR 0016). Annars står brandväggen öppen på värden.
func TestHostNetworkWorkloadsDeclareInbound(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			sel, ok := lit.Type.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Workload" {
				return true
			}
			fields := map[string]ast.Expr{}
			for _, e := range lit.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok {
						fields[id.Name] = kv.Value
					}
				}
			}
			if v, ok := fields["HostNetwork"].(*ast.Ident); !ok || v.Name != "true" {
				return true
			}
			found++
			if _, ok := fields["Inbound"]; !ok {
				t.Errorf("%s: arbetslast med HostNetwork saknar Inbound", fset.Position(lit.Pos()))
			}
			return true
		})
	}
	if found < 10 {
		t.Fatalf("hittade bara %d arbetslaster med HostNetwork", found)
	}
}
