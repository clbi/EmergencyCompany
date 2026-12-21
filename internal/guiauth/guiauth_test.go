package guiauth

import (
	"encoding/pem"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/services/idp"
)

func protected() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "hemligt:"+r.URL.Path) })
}

func newClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func read(r *http.Response) string {
	b, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	return string(b)
}

func TestCodeLogin(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := New(dir, nil); b.code != a.code {
		t.Fatal("the code should be the same after a restart")
	}
	srv := httptest.NewServer(a.Wrap(protected()))
	defer srv.Close()
	c := newClient()

	r, _ := c.Get(srv.URL + "/users.html")
	if r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/login?next=%2Fusers.html" {
		t.Fatalf("page without sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	r, _ = c.Get(srv.URL + "/api/steps")
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("API without sign-in: %d", r.StatusCode)
	}
	r, _ = c.Get(srv.URL + "/login")
	if page := read(r); !strings.Contains(page, "code shown") || strings.Contains(page, "company account") {
		t.Fatalf("inloggningssidan: %s", page)
	}
	r, _ = c.PostForm(srv.URL+"/login", url.Values{"code": {"00000000"}, "next": {"/users.html"}})
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", r.StatusCode)
	}
	r, _ = c.PostForm(srv.URL+"/login", url.Values{"code": {a.Code()}, "next": {"https://ond.example/"}})
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/" {
		t.Fatalf("right code: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	r, _ = c.Get(srv.URL + "/api/steps")
	if body := read(r); body != "hemligt:/api/steps" {
		t.Fatalf("after sign-in: %s", body)
	}
	_, _ = c.Get(srv.URL + "/logout")
	if r, _ = c.Get(srv.URL + "/api/steps"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after sign-out: %d", r.StatusCode)
	}
}

func TestCodeLockout(t *testing.T) {
	a, _ := New(t.TempDir(), nil)
	srv := httptest.NewServer(a.Wrap(protected()))
	defer srv.Close()
	c := newClient()
	for range maxFailures {
		_, _ = c.PostForm(srv.URL+"/login", url.Values{"code": {"1"}})
	}
	r, _ := c.PostForm(srv.URL+"/login", url.Values{"code": {a.code}})
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("lockout: %d", r.StatusCode)
	}
}

type dir map[string][]string // uid -> groups; password = uid

func (d dir) Authenticate(uid, pw string) (idp.Identity, error) {
	if pw != uid {
		return idp.Identity{}, idp.ErrBadCredentials
	}
	return d.Lookup(uid)
}

func (d dir) Lookup(uid string) (idp.Identity, error) {
	g, ok := d[uid]
	if !ok {
		return idp.Identity{}, idp.ErrNoUser
	}
	return idp.Identity{UID: uid, Name: uid, Groups: g}, nil
}

func TestOIDCLogin(t *testing.T) {
	stateDir := t.TempDir()
	a, _ := New(stateDir, nil)
	gui := httptest.NewServer(a.Wrap(protected()))
	defer gui.Close()

	idpTS := httptest.NewUnstartedServer(nil)
	idpTS.StartTLS()
	defer idpTS.Close()
	srv, err := idp.NewServer(idp.Config{Issuer: idpTS.URL, Company: "Exempel AB", Clients: []idp.Client{{
		ID: "dirigent", Name: "Dirigenten", SecretSHA256: idp.HashSecret("s3cret"), RedirectURIs: []string{gui.URL + "/oidc/callback"},
	}}}, dir{"admin": {"admins"}, "anna": {"ekonomi"}}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	idpTS.Config.Handler = srv.Handler()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idpTS.Certificate().Raw}))
	if err := SaveOIDC(stateDir, OIDCSettings{Config: oidcclient.Config{Issuer: idpTS.URL, ClientID: "dirigent", ClientSecret: "s3cret",
		RedirectURL: gui.URL + "/oidc/callback", Scopes: []string{"profile", "groups"}}, AdminGroup: "admins", CAPEM: ca}); err != nil {
		t.Fatal(err)
	}

	login := func(user string) (*http.Client, *http.Response) {
		c := newClient()
		c.Transport = idpTS.Client().Transport // trusts the identity service's certificate
		r, _ := c.Get(gui.URL + "/login")
		if !strings.Contains(read(r), "company account") {
			t.Fatal("the company account button is missing")
		}
		r, _ = c.Get(gui.URL + "/oidc/start?next=/users.html")
		r, _ = c.Get(r.Header.Get("Location")) // the identity service's sign-in page
		page := read(r)
		i := strings.Index(page, `name="req" value="`)
		req := page[i+18:]
		req = req[:strings.IndexByte(req, '"')]
		r, _ = c.PostForm(idpTS.URL+"/login", url.Values{"req": {req}, "username": {user}, "password": {user}})
		if r.StatusCode == http.StatusOK { // passkey offer: skip
			page := read(r)
			i := strings.Index(page, `<a href="`)
			href := page[i+9:]
			r, _ = c.Get(idpTS.URL + html.UnescapeString(href[:strings.IndexByte(href, '"')]))
		}
		r, _ = c.Get(r.Header.Get("Location")) // back to the conductor's callback
		return c, r
	}

	c, r := login("admin")
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/users.html" {
		t.Fatalf("admin: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	r, _ = c.Get(gui.URL + "/api/me")
	if body := read(r); !strings.Contains(body, `"admin"`) {
		t.Fatalf("api/me: %s", body)
	}

	c, r = login("anna")
	if loc := r.Header.Get("Location"); !strings.HasPrefix(loc, "/login?fel=") || !strings.Contains(loc, "admins") {
		t.Fatalf("anna borde nekas: %s", loc)
	}
	if r, _ = c.Get(gui.URL + "/api/steps"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anna kom in: %d", r.StatusCode)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{"/users.html": "/users.html", "//ond.example": "/", "https://x": "/", "": "/", "/\\ond": "/"} {
		if got := safeNext(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestKioskLogin(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, KioskKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(b))
	if again, _ := New(dir, nil); again.kioskKey != key {
		t.Fatal("the key should be the same after a restart")
	}
	h := a.Wrap(protected())

	// From another computer even the right key does not help.
	req := httptest.NewRequest("GET", "/login/kiosk?nyckel="+url.QueryEscape(key), nil)
	req.RemoteAddr = "192.0.2.10:4000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Location") != "/login" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("kiosk sign-in from outside: %d %v", rec.Code, rec.Header())
	}

	srv := httptest.NewServer(h)
	defer srv.Close()
	c := newClient()
	r, _ := c.Get(srv.URL + "/login/kiosk?nyckel=fel")
	if r.Header.Get("Location") != "/login" {
		t.Fatalf("wrong key: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	r, _ = c.Get(srv.URL + "/login/kiosk?nyckel=" + url.QueryEscape(key))
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/" {
		t.Fatalf("kioskinloggning: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if ck := r.Cookies(); len(ck) != 1 || ck[0].MaxAge < 24*3600*7 {
		t.Fatalf("the kiosk's session should be long: %+v", ck)
	}
	r, _ = c.Get(srv.URL + "/api/me")
	if page := read(r); !strings.Contains(page, "conductor screen") {
		t.Fatalf("/api/me: %s", page)
	}
}
