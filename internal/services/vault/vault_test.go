package vault

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/services/idp"
)

func openTemp(t *testing.T) (*Store, string, []byte) {
	t.Helper()
	key, _ := ParseKey(NewKey())
	p := filepath.Join(t.TempDir(), "valv.enc")
	s, err := Open(p, key)
	if err != nil {
		t.Fatal(err)
	}
	return s, p, key
}

func TestStoreEncryptedAndPersistent(t *testing.T) {
	s, p, key := openTemp(t)
	if err := s.Put("tjanster/radius/ap1", Entry{Value: "super-secret-value"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if bytes.Contains(raw, []byte("superhemligt")) || bytes.Contains(raw, []byte("radius")) {
		t.Fatal("the vault file contains plain text")
	}
	s2, err := Open(p, key)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s2.Get("tjanster/radius/ap1"); e.Value != "super-secret-value" {
		t.Fatalf("fick %q", e.Value)
	}
	other, _ := ParseKey(NewKey())
	if _, err := Open(p, other); err == nil {
		t.Fatal("the wrong key unlocked the vault")
	}
	for _, bad := range []string{"", "/a", "a/", "../x", "A/b", "a//b", "a/b c"} {
		if s.Put(bad, Entry{Value: "x"}) == nil {
			t.Errorf("the path %q was accepted", bad)
		}
	}
	e1, created, err := s.Generate("tjanster/db/losen", "dirigent")
	if err != nil || !created || len(e1.Value) != 32 {
		t.Fatalf("generate: %v %v %q", err, created, e1.Value)
	}
	e2, created, _ := s.Generate("tjanster/db/losen", "dirigent")
	if created || e2.Value != e1.Value {
		t.Fatal("generate overwrote an existing secret")
	}
	if got := s.List("tjanster/"); len(got) != 2 {
		t.Fatalf("list: %v", got)
	}
	if _, err := ParseKey("kort"); err == nil {
		t.Fatal("a short key was accepted")
	}
}

// pkiFor creates a CA and client certificates for the API tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dirigent-ca"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{c, key}
}

func (ca *testCA) client(t *testing.T, cn string) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestAPIAccessControl(t *testing.T) {
	store, _, _ := openTemp(t)
	ca := newTestCA(t)
	access := []Access{
		{CN: "dirigent", Prefixes: []string{""}, Write: true},
		{CN: "radius", Prefixes: []string{"tjanster/radius/"}},
	}
	ts := httptest.NewUnstartedServer(Handler(store, access, nil, nil, nil, nil))
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	ts.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	ts.StartTLS()
	defer ts.Close()
	clientAs := func(cert *tls.Certificate) *http.Client {
		tr := ts.Client().Transport.(*http.Transport).Clone()
		if cert != nil {
			tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
		}
		return &http.Client{Transport: tr}
	}
	do := func(c *http.Client, method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		return r.StatusCode, string(b)
	}
	dc, rc, oc := ca.client(t, "dirigent"), ca.client(t, "radius"), ca.client(t, "okand")
	dir, rad, unk, anon := clientAs(&dc), clientAs(&rc), clientAs(&oc), clientAs(nil)

	if code, body := do(dir, "PUT", "/v1/secrets/tjanster/radius/ap1", `{"generate":true}`); code != 200 || !strings.Contains(body, `"value"`) {
		t.Fatalf("dirigent generate: %d %s", code, body)
	}
	if code, _ := do(dir, "PUT", "/v1/secrets/tjanster/db/losen", `{"value":"abc"}`); code != 200 {
		t.Fatalf("dirigent put: %d", code)
	}
	if code, body := do(rad, "GET", "/v1/secrets/tjanster/radius/ap1", ""); code != 200 || !strings.Contains(body, `"updatedBy":"dirigent"`) {
		t.Fatalf("radius reads its own: %d %s", code, body)
	}
	cases := []struct {
		c            *http.Client
		method, path string
		want         int
	}{
		{rad, "GET", "/v1/secrets/tjanster/db/losen", 403},
		{rad, "PUT", "/v1/secrets/tjanster/radius/ap1", 403},
		{unk, "GET", "/v1/secrets/tjanster/radius/ap1", 403},
		{anon, "GET", "/v1/secrets/tjanster/radius/ap1", 401},
		{rad, "GET", "/v1/list?prefix=", 403},
		{dir, "GET", "/v1/secrets/does/not-exist", 404},
		{dir, "DELETE", "/v1/secrets/tjanster/db/losen", 204},
	}
	for _, c := range cases {
		if code, body := do(c.c, c.method, c.path, `{"value":"x"}`); code != c.want {
			t.Errorf("%s %s: %d (ville ha %d) %s", c.method, c.path, code, c.want, body)
		}
	}
	if code, body := do(dir, "GET", "/v1/list?prefix=tjanster/", ""); code != 200 || body != "[\"tjanster/radius/ap1\"]\n" {
		t.Fatalf("list: %d %s", code, body)
	}
	// The staff page requires sign-in.
	if code, _ := do(anon, "GET", "/api/delat", ""); code != 401 {
		t.Fatalf("api/delat without sign-in: %d", code)
	}
}

type fakeDir map[string][]string

func (d fakeDir) Authenticate(uid, password string) (idp.Identity, error) {
	if g, ok := d[uid]; ok && password == uid {
		return idp.Identity{UID: uid, Name: uid, Groups: g}, nil
	}
	return idp.Identity{}, idp.ErrBadCredentials
}

func (d fakeDir) Lookup(uid string) (idp.Identity, error) {
	if g, ok := d[uid]; ok {
		return idp.Identity{UID: uid, Name: uid, Groups: g}, nil
	}
	return idp.Identity{}, idp.ErrNoUser
}

func TestStaffPage(t *testing.T) {
	store, _, _ := openTemp(t)
	vaultTS := httptest.NewUnstartedServer(nil)
	vaultTS.StartTLS()
	defer vaultTS.Close()
	idpTS := httptest.NewUnstartedServer(nil)
	idpTS.StartTLS()
	defer idpTS.Close()
	srv, err := idp.NewServer(idp.Config{Issuer: idpTS.URL, Company: "Exempel AB", Clients: []idp.Client{{
		ID: "vault", Name: "Valvet", SecretSHA256: idp.HashSecret("s3cret"), RedirectURIs: []string{vaultTS.URL + "/oidc/callback"},
	}}}, fakeDir{"anna": {"personal"}, "gast": {"gaster"}, "berit": {"personal", "admins"}}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	idpTS.Config.Handler = srv.Handler()
	// Both test servers use the same httptest certificate.
	oc := oidcclient.New(oidcclient.Config{Issuer: idpTS.URL, ClientID: "vault", ClientSecret: "s3cret",
		RedirectURL: vaultTS.URL + "/oidc/callback", Scopes: []string{"profile", "groups"}}, idpTS.Client())
	vaultTS.Config.Handler = Handler(store, nil, oc, []string{"personal"}, []string{"admins"}, nil)

	login := func(user string) (*http.Client, *http.Response) {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, Transport: idpTS.Client().Transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		r, _ := c.Get(vaultTS.URL + "/")
		if r.Header.Get("Location") != "/login" {
			t.Fatalf("start page without sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
		}
		r, _ = c.Get(vaultTS.URL + "/login")
		r, _ = c.Get(r.Header.Get("Location"))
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
		r, _ = c.Get(r.Header.Get("Location"))
		return c, r
	}

	_, r := login("gast")
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("guest should be denied: %d", r.StatusCode)
	}

	c, r := login("anna")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("anna: %d %s", r.StatusCode, read(r))
	}
	_ = r.Body.Close()
	r, _ = c.Get(vaultTS.URL + "/")
	if body := read(r); r.StatusCode != 200 || !strings.Contains(body, "Shared passwords") {
		t.Fatalf("startsidan: %d", r.StatusCode)
	}
	jsonReq := func(method, path, body string, hdr map[string]string) (int, string) {
		req, _ := http.NewRequest(method, vaultTS.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r.StatusCode, read(r)
	}
	if code, body := jsonReq("PUT", "/api/delat/wifi-gaster", `{"title":"Guest Wi-Fi","value":"kaffe123","note":"On the fridge"}`, nil); code != 200 {
		t.Fatalf("spara: %d %s", code, body)
	}
	code, body := jsonReq("GET", "/api/delat", "", nil)
	if code != 200 || !strings.Contains(body, "Guest Wi-Fi") || strings.Contains(body, "kaffe123") {
		t.Fatalf("the list should have the title but not the password: %s", body)
	}
	if _, body := jsonReq("GET", "/api/delat/wifi-gaster", "", nil); !strings.Contains(body, "kaffe123") {
		t.Fatalf("visa: %s", body)
	}
	// Editing without a new password keeps the old one.
	jsonReq("PUT", "/api/delat/wifi-gaster", `{"title":"Wi-Fi guests","value":""}`, nil)
	if e, _ := store.Get("delat/wifi-gaster"); e.Value != "kaffe123" || e.Title != "Wi-Fi guests" || e.UpdatedBy != "anna" {
		t.Fatalf("after editing: %+v", e)
	}
	if code, _ := jsonReq("PUT", "/api/delat/x", `{"value":"y"}`, map[string]string{"Sec-Fetch-Site": "cross-site"}); code != 403 {
		t.Fatalf("call from another site: %d", code)
	}
	if code, _ := jsonReq("PUT", "/api/delat/a%2Fb", `{"value":"y"}`, nil); code != 400 {
		t.Fatalf("name with slash: %d", code)
	}
	if code, _ := jsonReq("DELETE", "/api/delat/wifi-gaster", "", map[string]string{"Content-Type": "text/plain"}); code != 403 {
		t.Fatalf("delete without X-Requested-With: %d", code)
	}
	if code, _ := jsonReq("DELETE", "/api/delat/wifi-gaster", "", map[string]string{"X-Requested-With": "vault"}); code != 204 {
		t.Fatalf("radering: %d", code)
	}
	// The services' secrets are not visible on the staff page.
	_ = store.Put("tjanster/radius/ap1", Entry{Value: "hemlig"})
	if _, body := jsonReq("GET", "/api/delat", "", nil); body != "[]\n" {
		t.Fatalf("listan: %s", body)
	}
	var tmp map[string]string
	_, body = jsonReq("GET", "/api/generera", "", nil)
	if json.Unmarshal([]byte(body), &tmp) != nil || len(tmp["value"]) != 32 {
		t.Fatalf("generera: %s", body)
	}

	// The services' passwords: administrators only, and read only.
	_ = store.Put("tjanster/windows-administrator", Entry{Title: "Windows: local administrator", Username: "Administrator", Value: "Losen1"})
	_ = store.Put("tjanster/dirigent/kontroll", Entry{Value: "ok"})
	if _, body := jsonReq("GET", "/api/behorighet", "", nil); !strings.Contains(body, `"admin":false`) {
		t.Fatalf("access for anna: %s", body)
	}
	if code, _ := jsonReq("GET", "/api/tjanster", "", nil); code != 403 {
		t.Fatalf("anna should not see the services' passwords: %d", code)
	}
	if code, _ := jsonReq("GET", "/api/tjanster/windows-administrator", "", nil); code != 403 {
		t.Fatalf("anna should not be able to show service passwords: %d", code)
	}
	c, _ = login("berit")
	if _, body := jsonReq("GET", "/api/behorighet", "", nil); !strings.Contains(body, `"admin":true`) {
		t.Fatalf("access for berit: %s", body)
	}
	code, body = jsonReq("GET", "/api/tjanster", "", nil)
	if code != 200 || !strings.Contains(body, "Windows: local administrator") || !strings.Contains(body, "radius/ap1") ||
		strings.Contains(body, "Losen1") || strings.Contains(body, "kontroll") {
		t.Fatalf("the service list: %d %s", code, body)
	}
	if _, body := jsonReq("GET", "/api/tjanster/radius/ap1", "", nil); !strings.Contains(body, "hemlig") {
		t.Fatalf("show service password: %s", body)
	}
	if code, _ := jsonReq("PUT", "/api/tjanster/radius/ap1", `{"value":"x"}`, nil); code != 405 {
		t.Fatalf("service passwords should not be changeable: %d", code)
	}
}

func read(r *http.Response) string {
	b, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	return string(b)
}
