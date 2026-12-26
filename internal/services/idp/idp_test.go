package idp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/go-webauthn/webauthn/webauthn"
)

// fakeUser is an account in fakeDir. Without a number it is 10000.
type fakeUser struct {
	password string
	number   int
}

type fakeDir map[string]fakeUser

func (f fakeDir) Authenticate(uid, pw string) (Identity, error) {
	if want, ok := f[uid]; !ok || want.password != pw {
		return Identity{}, ErrBadCredentials
	}
	return f.Lookup(uid)
}

func (f fakeDir) Lookup(uid string) (Identity, error) {
	u, ok := f[uid]
	if !ok {
		return Identity{}, ErrNoUser
	}
	if u.number == 0 {
		u.number = 10000
	}
	return Identity{UID: uid, Number: u.number, Name: "Anna Svensson", GivenName: "Anna", Surname: "Svensson", Mail: uid + "@exempel.se", Groups: []string{"ekonomi"}}, nil
}

const appRedirect = "https://app.exempel.se/callback"

type env struct {
	t      *testing.T
	srv    *Server
	ts     *httptest.Server
	client *http.Client
}

func setup(t *testing.T, clients ...Client) *env {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	if len(clients) == 0 {
		clients = []Client{
			{ID: "app", Name: "Appen", SecretSHA256: HashSecret("hemligt"), RedirectURIs: []string{appRedirect}},
			{ID: "spa", Name: "Webbappen", RedirectURIs: []string{appRedirect}},
		}
	}
	srv, err := NewServer(Config{Issuer: ts.URL, Company: "Exempel AB", Clients: clients},
		fakeDir{"anna": {password: "right-password"}}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv.Handler()
	jar, _ := cookiejar.New(nil)
	c := ts.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &env{t: t, srv: srv, ts: ts, client: c}
}

func (e *env) get(path string) *http.Response {
	e.t.Helper()
	r, err := e.client.Get(e.ts.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func body(r *http.Response) string {
	b, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	return string(b)
}

var reqRE = func(page string) string {
	i := strings.Index(page, `name="req" value="`)
	if i < 0 {
		return ""
	}
	rest := page[i+len(`name="req" value="`):]
	return rest[:strings.IndexByte(rest, '"')]
}

// login goes through the sign-in page and returns the redirect address to the app.
func (e *env) login(authQuery url.Values, user, pw string) (*http.Response, *url.URL) {
	e.t.Helper()
	r := e.get("/authorize?" + authQuery.Encode())
	if r.StatusCode == http.StatusFound {
		loc, _ := url.Parse(r.Header.Get("Location"))
		return r, loc
	}
	page := body(r)
	req := reqRE(page)
	if req == "" {
		e.t.Fatalf("no sign-in page: %d %s", r.StatusCode, page)
	}
	r, err := e.client.PostForm(e.ts.URL+"/login", url.Values{"req": {req}, "username": {user}, "password": {pw}})
	if err != nil {
		e.t.Fatal(err)
	}
	// Without a passkey the user is offered to create one; skip that.
	if r.StatusCode == http.StatusOK {
		page := body(r)
		i := strings.Index(page, `<a href="`)
		if i < 0 || !strings.Contains(page, `id="skip"`) {
			e.t.Fatalf("expected a passkey offer: %s", page)
		}
		href := page[i+len(`<a href="`):]
		href = html.UnescapeString(href[:strings.IndexByte(href, '"')])
		r = e.get(href)
	}
	loc, _ := url.Parse(r.Header.Get("Location"))
	return r, loc
}

func authQuery(client, verifier string) url.Values {
	q := url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {appRedirect},
		"scope": {"openid profile email groups"}, "state": {"s1"}, "nonce": {"n1"}}
	if verifier != "" {
		sum := sha256.Sum256([]byte(verifier))
		q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
		q.Set("code_challenge_method", "S256")
	}
	return q
}

func (e *env) token(form url.Values, basicUser, basicPass string) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	r, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(r.Body).Decode(&out)
	_ = r.Body.Close()
	return r.StatusCode, out
}

func TestCodeFlowConfidentialClient(t *testing.T) {
	e := setup(t)
	var disc map[string]any
	_ = json.Unmarshal([]byte(body(e.get("/.well-known/openid-configuration"))), &disc)
	if disc["issuer"] != e.ts.URL || disc["token_endpoint"] != e.ts.URL+"/token" {
		t.Fatalf("discovery: %v", disc)
	}

	// A wrong password gives the sign-in page again with an error message.
	r, _ := e.login(authQuery("app", ""), "anna", "wrong")
	if r.StatusCode != http.StatusUnauthorized || !strings.Contains(body(r), "Wrong username or password") {
		t.Fatalf("wrong password: %d", r.StatusCode)
	}

	_, loc := e.login(authQuery("app", ""), "anna", "right-password")
	if loc == nil || loc.Scheme+"://"+loc.Host+loc.Path != appRedirect || loc.Query().Get("state") != "s1" {
		t.Fatalf("redirect: %v", loc)
	}
	code := loc.Query().Get("code")
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect}}

	if st, out := e.token(form, "app", "wrong-secret"); st != 401 || out["error"] != "invalid_client" {
		t.Fatalf("wrong secret: %d %v", st, out)
	}
	st, out := e.token(form, "app", "hemligt")
	if st != 200 {
		t.Fatalf("token: %d %v", st, out)
	}
	claims, err := e.srv.keys.verify(out["id_token"].(string), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "anna" || claims["aud"] != "app" || claims["nonce"] != "n1" || claims["iss"] != e.ts.URL ||
		claims["email"] != "anna@exempel.se" || claims["groups"].([]any)[0] != "ekonomi" {
		t.Fatalf("id_token: %v", claims)
	}
	// The code can only be used once.
	if st, out := e.token(form, "app", "hemligt"); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("reused code: %d %v", st, out)
	}

	req, _ := http.NewRequest("GET", e.ts.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+out["access_token"].(string))
	ur, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	_ = json.NewDecoder(ur.Body).Decode(&info)
	_ = ur.Body.Close()
	if info["preferred_username"] != "anna" || info["name"] != "Anna Svensson" || info["iss"] != nil {
		t.Fatalf("userinfo: %v", info)
	}

	// The session makes the next sign-in go straight through (single sign-on).
	r = e.get("/authorize?" + authQuery("app", "").Encode())
	if r.StatusCode != http.StatusFound || !strings.Contains(r.Header.Get("Location"), "code=") {
		t.Fatalf("SSO: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	// After signing out, sign-in is required again.
	e.get("/logout")
	if r := e.get("/authorize?" + authQuery("app", "").Encode()); r.StatusCode != 200 {
		t.Fatalf("after sign-out: %d", r.StatusCode)
	}
}

func TestPublicClientNeedsPKCE(t *testing.T) {
	e := setup(t)
	r := e.get("/authorize?" + authQuery("spa", "").Encode())
	if loc, _ := url.Parse(r.Header.Get("Location")); r.StatusCode != 302 || loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("without PKCE: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	verifier := "a-long-random-verifier-1234567890"
	_, loc := e.login(authQuery("spa", verifier), "anna", "right-password")
	form := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {appRedirect},
		"client_id": {"spa"}, "code_verifier": {"wrong"}}
	if st, out := e.token(form, "", ""); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", st, out)
	}
	_, loc = e.login(authQuery("spa", verifier), "anna", "right-password")
	form.Set("code", loc.Query().Get("code"))
	form.Set("code_verifier", verifier)
	if st, out := e.token(form, "", ""); st != 200 || out["id_token"] == nil {
		t.Fatalf("PKCE: %d %v", st, out)
	}
}

func TestAuthorizeRejectsUnknownRedirect(t *testing.T) {
	e := setup(t)
	q := authQuery("app", "")
	q.Set("redirect_uri", "https://ond.example/")
	if r := e.get("/authorize?" + q.Encode()); r.StatusCode != 400 || r.Header.Get("Location") != "" {
		t.Fatalf("unknown redirect: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	q = authQuery("unknown", "")
	if r := e.get("/authorize?" + q.Encode()); r.StatusCode != 400 {
		t.Fatalf("unknown client: %d", r.StatusCode)
	}
}

func TestGroupRestriction(t *testing.T) {
	e := setup(t, Client{ID: "app", Name: "Ekonomisystemet", SecretSHA256: HashSecret("x"), RedirectURIs: []string{appRedirect}, Groups: []string{"ledning"}})
	r, _ := e.login(authQuery("app", ""), "anna", "right-password")
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("grupp: %d", r.StatusCode)
	}
}

func TestLockout(t *testing.T) {
	e := setup(t)
	for range maxFailures {
		e.login(authQuery("app", ""), "anna", "wrong")
	}
	r, _ := e.login(authQuery("app", ""), "anna", "right-password")
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("lockout: %d", r.StatusCode)
	}
}

func TestKeyPersists(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k.pem")
	a, err := loadOrCreateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadOrCreateKey(p)
	if err != nil || a.kid != b.kid {
		t.Fatalf("nyckeln byttes: %v", err)
	}
}

func TestLDAPDirectory(t *testing.T) {
	d, err := ldap.OpenDirectory(filepath.Join(t.TempDir(), "k.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.PutUser(ldap.User{UID: "anna", GivenName: "Anna", Surname: "Svensson", Mail: "anna@exempel.se"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPassword("anna", "right-password-123"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PutGroup(ldap.Group{CN: "ekonomi", Members: []string{"anna"}}); err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	srv, err := ldap.NewLDAPServer(d, "exempel.se", false, nil).Server()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Run(addr) }()
	t.Cleanup(func() { _ = srv.Stop() })
	for i := 0; i < 100 && !srv.Ready(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	dir := &LDAPDirectory{URL: "ldap://" + addr, BaseDN: "dc=exempel,dc=se"}
	id, err := dir.Authenticate("Anna@exempel.se", "right-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if id.UID != "anna" || id.Mail != "anna@exempel.se" || len(id.Groups) != 1 || id.Groups[0] != "ekonomi" || id.GivenName != "Anna" {
		t.Fatalf("%+v", id)
	}
	dir.BindDN, dir.BindPassword = "uid=anna,ou=people,dc=exempel,dc=se", "right-password-123"
	if found, err := dir.Lookup("anna"); err != nil || found.Number != 10000 || id.Number != 10000 {
		t.Fatalf("the account's number: %+v %+v %v", id, found, err)
	}
	for _, bad := range [][2]string{{"anna", "wrong"}, {"unknown", "x"}, {"anna,ou=x", "y"}, {"anna", ""}} {
		if _, err := dir.Authenticate(bad[0], bad[1]); err != ErrBadCredentials {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

func TestRequirePasskeysForcesEnrollment(t *testing.T) {
	e := setup(t)
	e.srv.cfg.RequirePasskeys = true
	r := e.get("/authorize?" + authQuery("app", "").Encode())
	req := reqRE(body(r))
	r, err := e.client.PostForm(e.ts.URL+"/login", url.Values{"req": {req}, "username": {"anna"}, "password": {"right-password"}})
	if err != nil {
		t.Fatal(err)
	}
	page := body(r)
	if r.StatusCode != 200 || !strings.Contains(page, "passkey-register") || strings.Contains(page, `id="skip"`) {
		t.Fatalf("registration not required: %d", r.StatusCode)
	}
	// The session is not enough to get further without a passkey.
	r = e.get("/authorize?" + authQuery("app", "").Encode())
	if r.StatusCode != 200 || !strings.Contains(body(r), "passkey-register") {
		t.Fatalf("got further without a passkey: %d", r.StatusCode)
	}
	// With a passkey the password can no longer be used.
	if err := e.srv.passkeys.add(Identity{UID: "anna", Number: 10000}, webauthn.Credential{ID: []byte{1, 2, 3}}, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	e.client.Jar, _ = cookiejar.New(nil)
	r, _ = e.login(authQuery("app", ""), "anna", "right-password")
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("password accepted despite passkey: %d", r.StatusCode)
	}
}

func TestPasskeyEndpointsNeedJSONAndSession(t *testing.T) {
	e := setup(t)
	r, err := e.client.PostForm(e.ts.URL+"/passkey/register/begin", url.Values{})
	if err != nil || r.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("form accepted: %v %d", err, r.StatusCode)
	}
	r, err = e.client.Post(e.ts.URL+"/passkey/register/begin", "application/json", strings.NewReader("{}"))
	if err != nil || r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without session: %v %d", err, r.StatusCode)
	}
	r, err = e.client.Post(e.ts.URL+"/passkey/login/begin", "application/json", strings.NewReader(`{"req":"unknown"}`))
	if err != nil || r.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown request: %v %d", err, r.StatusCode)
	}
	// With a valid sign-in request you get a challenge.
	req := reqRE(body(e.get("/authorize?" + authQuery("app", "").Encode())))
	r, err = e.client.Post(e.ts.URL+"/passkey/login/begin", "application/json", strings.NewReader(`{"req":"`+req+`"}`))
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("login/begin: %v %d", err, r.StatusCode)
	}
	var out struct {
		Ceremony  string         `json:"ceremony"`
		PublicKey map[string]any `json:"publicKey"`
	}
	_ = json.NewDecoder(r.Body).Decode(&out)
	_ = r.Body.Close()
	if out.Ceremony == "" || out.PublicKey["challenge"] == nil || out.PublicKey["rpId"] != "127.0.0.1" {
		t.Fatalf("%+v", out)
	}
}

func TestAccountPage(t *testing.T) {
	e := setup(t)
	if page := body(e.get("/konto")); !strings.Contains(page, `name="req"`) {
		t.Fatal("the account page did not require sign-in")
	}
	req := reqRE(body(e.get("/konto")))
	r, err := e.client.PostForm(e.ts.URL+"/login", url.Values{"req": {req}, "username": {"anna"}, "password": {"right-password"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body(r), "/konto") {
		t.Fatal("registration does not lead back to the account")
	}
	if page := body(e.get("/konto")); !strings.Contains(page, "Anna Svensson") || !strings.Contains(page, "no passkey") {
		t.Fatalf("kontosidan: %s", page)
	}
}

func TestPasskeyStorePersists(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p.json")
	s, _ := openPasskeys(p)
	anna := Identity{UID: "anna", Number: 10000}
	u := s.webauthnUser(anna)
	if err := s.add(anna, webauthn.Credential{ID: []byte("abc")}, "Telefonen", time.Now()); err != nil {
		t.Fatal(err)
	}
	s2, err := openPasskeys(p)
	if err != nil {
		t.Fatal(err)
	}
	wu, ok := s2.byHandle(u.handle)
	if !ok || wu.uid != "anna" || wu.number != 10000 || len(wu.creds) != 1 || s2.list(anna)[0].Name != "Telefonen" {
		t.Fatalf("%v %v", ok, wu)
	}
	if removed, err := s2.remove(anna, s2.list(anna)[0].ID()); !removed || err != nil {
		t.Fatal("could not remove")
	}
	if _, ok := s2.byHandle(u.handle); ok {
		t.Fatal("users without passkeys should not be able to sign in")
	}
}

// People type https://id.<domain> by hand: the root leads to the account page.
func TestRootGoesToAccount(t *testing.T) {
	e := setup(t)
	r := e.get("/")
	_ = r.Body.Close()
	if r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/konto" {
		t.Fatalf("GET / gave %d to %q", r.StatusCode, r.Header.Get("Location"))
	}
	r = e.get("/finnsinte")
	_ = r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("an unknown path gave %d", r.StatusCode)
	}
}
