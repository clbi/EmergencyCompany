package clientagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// countingSys counts the installations and "installs" by creating
// the file the package is recognised by.
type countingSys struct {
	Simulated
	detect   string
	installs int
}

func (c *countingSys) Install(context.Context, string, []string) error {
	c.installs++
	return os.WriteFile(c.detect, nil, 0o644)
}

// A package that is to be kept updated is reinstalled when the file is replaced,
// but not at every check-in.
func TestPackageUpgrade(t *testing.T) {
	dir := t.TempDir()
	content := []byte("version 1")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(content) }))
	defer ts.Close()
	sum := func() string { h := sha256.Sum256(content); return hex.EncodeToString(h[:]) }
	sys := &countingSys{detect: filepath.Join(dir, "Program.exe")}
	a := &Agent{Dir: dir, Sys: sys, client: ts.Client()}
	pkg := func() clientapi.Package {
		return clientapi.Package{Name: "program.msi", URL: ts.URL, SHA256: sum(), DetectFile: sys.detect, Upgrade: true}
	}
	ctx := context.Background()

	a.apply(ctx, clientapi.Instructions{Packages: []clientapi.Package{pkg()}})
	a.apply(ctx, clientapi.Instructions{Packages: []clientapi.Package{pkg()}})
	if sys.installs != 1 || !a.packageResults[0].Installed {
		t.Fatalf("installationer %d, %+v", sys.installs, a.packageResults)
	}
	content = []byte("version 2")
	a.apply(ctx, clientapi.Instructions{Packages: []clientapi.Package{pkg()}})
	a.apply(ctx, clientapi.Instructions{Packages: []clientapi.Package{pkg()}})
	if sys.installs != 2 {
		t.Fatalf("updated %d times, expected once", sys.installs-1)
	}
	var saved map[string]string
	b, _ := os.ReadFile(filepath.Join(dir, packagesFile))
	if json.Unmarshal(b, &saved) != nil || saved["program.msi"] != sum() {
		t.Fatalf("sparat: %s", b)
	}

	// If the program already existed when the agent first saw the package, it is assumed to be
	// that version.
	_ = os.Remove(filepath.Join(dir, packagesFile))
	a.apply(ctx, clientapi.Instructions{Packages: []clientapi.Package{pkg()}})
	if sys.installs != 2 {
		t.Fatal("reinstalled a program that already existed")
	}
	// Packages without Upgrade are only installed when they are missing.
	p := pkg()
	p.Upgrade, p.Name = false, "annat"
	content = []byte("version 3")
	p.SHA256 = sum()
	a.apply(ctx, clientapi.Instructions{Packages: []clientapi.Package{p}})
	if sys.installs != 2 {
		t.Fatal("reinstalled a package without Upgrade")
	}
}
