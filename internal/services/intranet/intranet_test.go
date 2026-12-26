package intranet

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jimlambrt/gldap"

	"github.com/clbi/emergencycompany/internal/docstore"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/weblogin"
)

type fakeDirectory struct {
	contacts []Contact
	err      error
}

func (d fakeDirectory) Contacts() ([]Contact, error) { return d.contacts, d.err }

var testGuide = Guide{Company: "Contoso & Co", SignIn: "https://id.contoso.se", Chat: "https://chatt.contoso.se",
	Vault: "https://valv.contoso.se", VPN: "https://vpn.contoso.se", FileServer: "filer.contoso.se",
	Devices: "http://klient.contoso.se", WiFi: "Contoso", WiFiServer: "radius.contoso.se"}

type client struct {
	t *testing.T
	h http.Handler
	// cookie is the session, empty when not signed in.
	cookie string
}

func (c client) do(method, path, body string) (int, string) {
	c.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if c.cookie != "" {
		r.AddCookie(&http.Cookie{Name: weblogin.CookieName("ec_intranet"), Value: c.cookie})
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Body)
	return w.Code, string(b)
}

func newTestServer(t *testing.T, g Guide, d directory) *server {
	t.Helper()
	docs, err := docstore.Open(filepath.Join(t.TempDir(), "documents"))
	if err != nil {
		t.Fatal(err)
	}
	return newServer(g, d, docs, nil, nil)
}

func TestPagesNeedSignIn(t *testing.T) {
	s := newTestServer(t, testGuide, fakeDirectory{contacts: []Contact{{UID: "anna", Name: "Anna"}}})
	c := client{t, s.handler(), ""}
	if code, _ := c.do("GET", "/", ""); code != http.StatusFound {
		t.Errorf("start page without sign-in: %d", code)
	}
	if code, body := c.do("GET", "/api/contacts", ""); code != http.StatusUnauthorized || strings.Contains(body, "Anna") {
		t.Errorf("contacts without sign-in: %d %s", code, body)
	}
	if code, _ := c.do("GET", "/healthz", ""); code != http.StatusOK {
		t.Errorf("healthz: %d", code)
	}
}

func TestGuideShowsOnlyWhatTheCompanyHas(t *testing.T) {
	s := newTestServer(t, testGuide, fakeDirectory{})
	_, body := client{t, s.handler(), s.auth.StartSession("anna")}.do("GET", "/", "")
	for _, want := range []string{"Contoso &amp; Co", "https://id.contoso.se/konto", "https://chatt.contoso.se", `\\filer.contoso.se\gemensam`,
		"smb://filer.contoso.se", "https://valv.contoso.se", "https://vpn.contoso.se", "<b>Contoso</b>", "radius.contoso.se", "http://klient.contoso.se"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	for _, not := range []string{"Microsoft 365"} {
		if strings.Contains(body, not) {
			t.Errorf("the page has %q", not)
		}
	}
	s = newTestServer(t, Guide{Company: "Contoso", SignIn: "https://id.contoso.se", Microsoft365: true}, fakeDirectory{})
	_, body = client{t, s.handler(), s.auth.StartSession("anna")}.do("GET", "/", "")
	if !strings.Contains(body, "Microsoft 365") {
		t.Error("the page lacks Microsoft 365")
	}
	for _, not := range []string{"<h3>Wi-Fi", "<h3>Chat", "<h3>Files", "WireGuard", "<th>Chat"} {
		if strings.Contains(body, not) {
			t.Errorf("the page has %q", not)
		}
	}
}

func TestContactsLinkToTheChat(t *testing.T) {
	people := fakeDirectory{contacts: []Contact{{UID: "anna.berg", Name: "Anna Berg", Title: "Finance manager", Phone: "070-123 45 67"}}}
	noChat := testGuide
	noChat.Chat = ""
	for want, g := range map[string]Guide{"https://chatt.contoso.se/people/anna.berg": testGuide, "": noChat} {
		s := newTestServer(t, g, people)
		var out []contactItem
		code, body := client{t, s.handler(), s.auth.StartSession("bo")}.do("GET", "/api/contacts", "")
		if err := json.Unmarshal([]byte(body), &out); err != nil || code != http.StatusOK || len(out) != 1 {
			t.Fatalf("%d %s %v", code, body, err)
		}
		if out[0].Chat != want || out[0].Phone != "070-123 45 67" || out[0].Title != "Finance manager" {
			t.Errorf("want the chat link %q: %+v", want, out[0])
		}
	}
}

func TestDirectoryDown(t *testing.T) {
	s := newTestServer(t, testGuide, fakeDirectory{err: errors.New("dial tcp 10.20.0.1:636")})
	code, body := client{t, s.handler(), s.auth.StartSession("anna")}.do("GET", "/api/contacts", "")
	if code != http.StatusBadGateway || strings.Contains(body, "10.20") {
		t.Fatalf("%d %s", code, body)
	}
}

// The contacts come from the real directory over LDAPS, with the intranet's
// service account.
func TestContactsFromDirectory(t *testing.T) {
	d, err := ldap.OpenDirectory(filepath.Join(t.TempDir(), "directory.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []ldap.User{
		{UID: "bo", GivenName: "Bo", Surname: "Ek", Disabled: true, Phone: "1234"},
		{UID: "cia", GivenName: "Cia", Surname: "Dahl"},
		{UID: "anna", GivenName: "Anna", Surname: "Berg", Mail: "anna@contoso.se", Phone: "+46 70 123 45 67", Title: "Finance manager"},
	} {
		if _, err := d.PutUser(u); err != nil {
			t.Fatal(err)
		}
	}
	hash, err := ldap.HashPassword("service-password")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.LoadOrCreateCA(t.TempDir(), "Test CA")
	if err != nil {
		t.Fatal(err)
	}
	crt, err := ca.IssueKeyPair("ldap", pki.Server, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ls := ldap.NewLDAPServer(d, "contoso.se", false, nil)
	ls.Services = map[string]string{"intranet": hash}
	srv, err := ls.Server()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	go func() {
		_ = srv.Run(addr, gldap.WithTLSConfig(&tls.Config{Certificates: []tls.Certificate{crt}, MinVersion: tls.VersionTLS12}))
	}()
	t.Cleanup(func() { _ = srv.Stop() })
	for i := 0; i < 100 && !srv.Ready(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	base := ldap.BaseDN("contoso.se")
	dir := &ldapDirectory{cfg: LDAPConfig{URL: "ldaps://" + addr, BaseDN: base, BindDN: ldap.ServiceDN(base, "intranet"), BindPassword: "service-password"},
		tls: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	got, err := dir.Contacts()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != (Contact{UID: "anna", Name: "Anna Berg", Title: "Finance manager", Phone: "+46 70 123 45 67", Mail: "anna@contoso.se"}) || got[1].UID != "cia" {
		t.Fatalf("%+v", got)
	}
	dir.cfg.BindPassword = "wrong"
	if _, err := dir.Contacts(); err == nil {
		t.Fatal("a wrong password was accepted")
	}
}
