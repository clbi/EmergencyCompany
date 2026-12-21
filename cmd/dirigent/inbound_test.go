package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// Every workload with HostNetwork must say which ports the host's firewall
// should let in (ADR 0016). Otherwise the firewall stays open on the host.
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
				t.Errorf("%s: workload with HostNetwork lacks Inbound", fset.Position(lit.Pos()))
			}
			return true
		})
	}
	if found < 10 {
		t.Fatalf("found only %d workloads with HostNetwork", found)
	}
}
