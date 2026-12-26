package weblogin

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/channels/3": "/channels/3", "/documents/a?x=1": "/documents/a?x=1", "/": "/",
		"": "/", "https://evil.example": "/", "//evil.example": "/", `/\evil.example`: "/", "javascript:alert(1)": "/",
		"/x; url=https://evil.example": "/", "/a\r\nSet-Cookie: x=y": "/", "channels": "/", "/\t/evil.example": "/",
	} {
		if got := localPath(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

type memStore map[string]string

func (m memStore) SaveSession(id, user string, _ time.Time) error { m[id] = user; return nil }
func (m memStore) Session(id string) (string, error)              { return m[id], nil }
func (m memStore) DeleteSession(id string) error                  { delete(m, id); return nil }

func TestKeepSessions(t *testing.T) {
	st := memStore{}
	a := New(nil, nil, "c", nil)
	a.KeepSessions(st, time.Hour)
	id := a.StartSession("anna", "admins")
	if _, ok := st[id]; ok || len(st) != 1 {
		t.Fatal("the store has the cookie itself, or nothing")
	}
	// Another process with the same store knows the session.
	b := New(nil, nil, "c", nil)
	b.KeepSessions(st, time.Hour)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "c", Value: id})
	if got := b.User(r); got != "anna" {
		t.Errorf("%q", got)
	}
	if b.InGroup(r, "admins") {
		t.Error("groups are not kept")
	}
	b.End(httptest.NewRecorder(), r)
	if a.User(r) != "" {
		t.Error("the session still works after signing out")
	}
}
