package chat

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// The chat is healthy once it has read the directory, and stays so when the
// directory goes down later.
func TestHealth(t *testing.T) {
	e := newEnv(t)
	health := func() int {
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
		return w.Code
	}
	e.dir.change(func(d *fakeDirectory) { d.err = errors.New("invalid credentials") })
	if e.s.sync() == nil || health() != http.StatusOK {
		t.Fatal("not healthy when the directory goes down")
	}
	e.s = newServer("Contoso", e.s.st, e.dir, nil, nil)
	e.h = e.s.handler()
	if e.s.sync() == nil || health() != http.StatusServiceUnavailable {
		t.Fatal("healthy without having read the directory")
	}
	e.dir.change(func(d *fakeDirectory) { d.err = nil })
	if e.sync(); health() != http.StatusOK {
		t.Fatal("not healthy after reading the directory")
	}
}

// A new company has no users when the chat starts. When there have been users,
// an empty directory is a fault and nobody is signed out.
func TestEmptyDirectory(t *testing.T) {
	e := newEnv(t)
	anna := e.user("anna")
	e.dir.change(func(d *fakeDirectory) { d.people, d.groups = nil, nil })
	if e.s.sync() == nil {
		t.Error("an empty directory is accepted when there are users")
	}
	if code := anna.do("GET", "/api/state", nil, nil); code != http.StatusOK {
		t.Errorf("signed out by an empty directory: %d", code)
	}

	st, err := openStore(filepath.Join(t.TempDir(), "chat.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	s := newServer("Contoso", st, e.dir, nil, nil)
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if w.Code != http.StatusOK {
		t.Errorf("a new company: %d", w.Code)
	}
}
