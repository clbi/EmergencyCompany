package weblogin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
)

func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/channels/3": "/channels/3", "/documents/a?x=1": "/documents/a?x=1", "/": "/",
		"": "/", "https://evil.example": "/", "//evil.example": "/", `/\evil.example`: "/", "javascript:alert(1)": "/",
		"/x; url=https://evil.example": "/", "/a\r\nSet-Cookie: x=y": "/", "channels": "/", "/\t/evil.example": "/", "/" + strings.Repeat("x", maxNext): "/",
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
	r.AddCookie(&http.Cookie{Name: CookieName("c"), Value: id})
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

func TestFlow(t *testing.T) {
	a := New(nil, nil, "c", nil)
	now := time.Now()
	a.now = func() time.Time { return now }
	in := flow{Flow: oidcclient.Flow{State: randomToken(), Nonce: randomToken(), Verifier: "the verifier"}, Expires: now.Add(flowTTL),
		Next: "/" + strings.Repeat("x", maxNext-1)}
	c, err := a.sealFlow(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(c) > 3800 {
		t.Errorf("%d bytes do not fit in a cookie", len(c))
	}
	if f, ok := a.openFlow(c); !ok || f.Flow != in.Flow || f.Next != in.Next {
		t.Errorf("%+v %v", f, ok)
	}
	for _, bad := range []string{"", "x", c[:len(c)-2], "A" + c[1:] + "A"} {
		if _, ok := a.openFlow(bad); ok {
			t.Errorf("%.20q was accepted", bad)
		}
	}
	if _, ok := New(nil, nil, "c", nil).openFlow(c); ok {
		t.Error("a sign-in that another server started")
	}
	now = now.Add(flowTTL)
	if _, ok := a.openFlow(c); ok {
		t.Error("it does not expire")
	}
}
