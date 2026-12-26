package chat

import (
	"errors"
	"net/http"
	"net/http/httptest"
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
