package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/export"
)

type guideClient struct {
	t    *testing.T
	base string
}

func (c guideClient) do(method, path string, body any, want int) guideState {
	c.t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		r = bytes.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			c.t.Fatal(err)
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.base+path, r)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("X-Passphrase", "correct horse battery")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		c.t.Fatalf("%s %s: %s %s", method, path, resp.Status, data)
	}
	var s guideState
	_ = json.Unmarshal(data, &s)
	return s
}

func startGuide(t *testing.T, g *guide) guideClient {
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.Handler = g.handler(srv.Listener.Addr().String(), "secret")
	srv.Start()
	t.Cleanup(srv.Close)
	return guideClient{t, srv.URL + "/secret/"}
}

func (c guideClient) wait(source, state string) guideState {
	c.t.Helper()
	for range 100 {
		if s := c.do("GET", "api/state", nil, 200); s.Sources[source].State == state {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.t.Fatalf("%s never became %s", source, state)
	return guideState{}
}

func TestGuide(t *testing.T) {
	g := newGuide(t.Context())
	var adErr error
	g.collect = func(_ context.Context, source string, req runRequest, o options) (*export.Bundle, error) {
		if source != "ad" || req.User != "anna@corp.example.com" || req.Password != "pw" {
			t.Errorf("%s: %+v", source, req)
		}
		o.say("  reading users")
		if adErr != nil {
			return nil, adErr
		}
		b := export.New("test")
		b.Manifest.Sources = []string{"ad:corp.example.com"}
		b.Manifest.Suggestions.Company = "Example"
		b.Users = []export.User{{UID: "anna", GivenName: "Anna", Surname: "Ek"}}
		return b, nil
	}
	c := startGuide(t, g)
	dir := t.TempDir()
	saveReq := map[string]any{"folder": dir, "fileName": "pkg", "company": "Example AB", "passphrase": "correct horse battery"}
	c.do("POST", "api/save", saveReq, 400) // nothing collected yet

	ad := map[string]any{"user": " anna@corp.example.com ", "password": "pw"}
	c.do("POST", "api/run/ad", ad, 200)
	if s := c.wait("ad", "done"); s.Users != 1 || !s.Unsaved || s.Company != "Example" {
		t.Fatalf("%+v", s)
	}
	// A failed new attempt keeps what was read before.
	adErr = errors.New("no contact")
	c.do("POST", "api/run/ad", ad, 200)
	if s := c.wait("ad", "failed"); s.Users != 1 || s.Sources["ad"].Error != "no contact" {
		t.Fatalf("%+v", s)
	}

	s := c.do("POST", "api/documents?kind=crisis-plan&name=plan.txt", []byte("call Anna"), 200)
	id := s.Documents[0].ID
	if s.Documents[0].Publish {
		t.Fatal("a document must not be published unless someone chooses it")
	}
	c.do("PUT", "api/documents/"+id, map[string]any{"publish": true, "text": "call Bertil"}, 200)
	c.do("PUT", "api/documents/"+id, map[string]any{"text": " "}, 400)
	c.do("POST", "api/documents?name=empty.txt", []byte{}, 400)

	short := map[string]any{"folder": dir, "fileName": "pkg", "passphrase": "short"}
	c.do("POST", "api/save", short, 400)
	s = c.do("POST", "api/save", saveReq, 200)
	if s.Unsaved || s.Saved != filepath.Join(dir, "pkg.ecx") {
		t.Fatalf("%+v", s)
	}
	c.do("POST", "api/save", saveReq, 409)
	saveReq["overwrite"] = true
	c.do("POST", "api/save", saveReq, 200)

	data, err := os.ReadFile(s.Saved)
	if err != nil {
		t.Fatal(err)
	}
	b, err := export.Read(data, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if b.Manifest.Suggestions.Company != "Example AB" || len(b.Users) != 1 || len(b.Documents) != 1 ||
		!b.Documents[0].Publish || string(b.Documents[0].Data) != "call Bertil" {
		t.Fatalf("%+v", b)
	}

	// Next month: the documents come along from the package.
	c = startGuide(t, newGuide(t.Context()))
	if s = c.do("POST", "api/previous", data, 200); len(s.Documents) != 1 || s.Users != 1 || s.Previous == "" {
		t.Fatalf("%+v", s)
	}
	if s = c.do("DELETE", "api/documents/"+id, nil, 200); len(s.Documents) != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestGuideIsPrivate(t *testing.T) {
	c := startGuide(t, newGuide(t.Context()))
	get := func(url, host string) int {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := get(c.base, ""); got != 200 {
		t.Errorf("the page: %d", got)
	}
	if got := get(strings.Replace(c.base, "secret", "guess", 1)+"api/state", ""); got != 404 {
		t.Errorf("without the secret path: %d", got)
	}
	if got := get(c.base+"api/state", "evil.example:80"); got != 404 {
		t.Errorf("with another host name: %d", got)
	}
}

func TestSaveKeepsPrevious(t *testing.T) {
	file := filepath.Join(t.TempDir(), "old.zip")
	b := export.New("test")
	d, err := export.NewDocument("insurance", "", "policy.pdf", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	b.Documents = []export.Document{d}
	if err := save(file, b, "", false); err != nil {
		t.Fatal(err)
	}
	if err := save(file, b, "", false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrote: %v", err)
	}
	prev, err := readPrevious(file, "unused passphrase")
	if err != nil || len(prev.Documents) != 1 {
		t.Fatalf("%v %+v", err, prev)
	}
}
