package gui

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

// The pages redraw themselves every few seconds. Someone who reads a log must not be
// moved to its start. Needs a real browser: it is skipped without node and Playwright.
func TestLogKeepsPlace(t *testing.T) {
	if err := exec.Command("node", "-e", "require('playwright')").Run(); err != nil {
		t.Skip("no node with playwright")
	}
	sub, err := fs.Sub(static, "static")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServerFS(sub))
	answer := func(path, body string) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, body)
		})
	}
	answer("/api/datorer", `{"conductor":{"version":"1"},"candidates":[],"clients":[],"hosts":[
		{"name":"vard1","addr":"10.0.0.2","online":true,"workloads":[{"name":"idp","kind":"container","state":"running"}]}]}`)
	answer("/api/apps", `{"apps":[{"name":"wiki","on":"vard1","image":"wiki:1","state":"running"}],
		"hosts":["vard1"],"secrets":[],"registries":[],"templates":[],"domain":"example.com","step":{"state":"done"}}`)
	// Every answer has a new first line, as when the oldest lines fall out of a log.
	var n atomic.Int64
	log := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"text":"answer %d`, n.Add(1))
		for i := range 300 {
			_, _ = fmt.Fprintf(w, `\nline %d`, i)
		}
		_, _ = fmt.Fprint(w, `"}`)
	}
	mux.HandleFunc("GET /api/datorer/dirigent/logg", log)
	mux.HandleFunc("GET /api/datorer/vardar/{host}/tjanster/{name}/logg", log)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	out, err := exec.Command("node", "testdata/logplace.js", srv.URL).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, strings.TrimSpace(string(out)))
	}
}
