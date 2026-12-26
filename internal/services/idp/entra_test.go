package idp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/m365"
	"github.com/clbi/emergencycompany/internal/m365/m365test"
)

// entraSetup gives an identity service with Microsoft 365 as a SAML app and a
// fake tenant where contoso.se is federated to it, with the user anna.
func entraSetup(t *testing.T) (*env, *m365test.Tenant) {
	t.Helper()
	f := m365test.New(t)
	f.Domains["contoso.se"] = &m365.Domain{ID: "contoso.se", IsVerified: true}
	sp := EntraServiceProvider("contoso.se")
	sp.ACSURLs = []string{f.SignInURL()} // instead of login.microsoftonline.com
	e := setup(t)
	srv, err := NewServer(Config{Issuer: e.ts.URL, Company: "Contoso AB", SAML: []SAMLServiceProvider{sp}},
		fakeDir{"anna": {password: "right-password"}}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	e.ts.Config.Handler = srv.Handler()

	ctx := context.Background()
	c := f.Client()
	opt := m365.SyncOptions{Domain: "contoso.se", NewPassword: func() string { return "abcd-1234-efgh" }}
	if _, err := c.SyncUsers(ctx, []m365.User{{UID: "anna", GivenName: "Anna"}}, opt); err != nil {
		t.Fatal(err)
	}
	// The conductor reads the certificate from the metadata, as in production.
	var md struct {
		Cert string `xml:"IDPSSODescriptor>KeyDescriptor>KeyInfo>X509Data>X509Certificate"`
	}
	if err := xml.Unmarshal([]byte(body(e.get("/saml/metadata"))), &md); err != nil {
		t.Fatal(err)
	}
	der, _ := base64.StdEncoding.DecodeString(md.Cert)
	if err := c.Federate(ctx, "contoso.se", m365.Federation{
		DisplayName: "Contoso AB", IssuerURI: SAMLEntityID(e.ts.URL), SignInURI: e.ts.URL + "/saml/sso",
		SignOutURI: e.ts.URL + "/logout", SigningCert: der,
	}); err != nil {
		t.Fatal(err)
	}
	return e, f
}

// entraLogin does what a browser does when Microsoft sends the user to the
// identity service, and returns the form to Microsoft.
func entraLogin(t *testing.T, e *env, f *m365test.Tenant) string {
	t.Helper()
	r, err := e.client.PostForm(e.ts.URL+"/saml/sso", url.Values{"SAMLRequest": {f.AuthnRequest("_req1")}, "RelayState": {"estsredirect"}})
	if err != nil {
		t.Fatal(err)
	}
	page := body(r)
	if req := reqRE(page); req != "" {
		if !strings.Contains(page, "Microsoft 365") {
			t.Fatal("the sign-in page does not say it is for Microsoft 365")
		}
		r, _ = e.client.PostForm(e.ts.URL+"/login", url.Values{"req": {req}, "username": {"anna"}, "password": {"right-password"}})
		if r.StatusCode == http.StatusOK { // passkey offer
			p := body(r)
			i := strings.Index(p, `<a href="`)
			href := p[i+len(`<a href="`):]
			r = e.get(html.UnescapeString(href[:strings.IndexByte(href, '"')]))
		} else {
			r = e.get(strings.TrimPrefix(r.Header.Get("Location"), e.ts.URL))
		}
		page = body(r)
	}
	if !strings.Contains(page, `action="`+f.SignInURL()+`"`) || formValue(page, "RelayState") != "estsredirect" {
		t.Fatalf("no form to Microsoft: %d %s", r.StatusCode, page)
	}
	return formValue(page, "SAMLResponse")
}

func entraPost(t *testing.T, f *m365test.Tenant, samlResponse string) (int, map[string]any) {
	t.Helper()
	r, err := f.HTTP().PostForm(f.SignInURL(), url.Values{"SAMLResponse": {samlResponse}})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(r.Body).Decode(&out)
	_ = r.Body.Close()
	return r.StatusCode, out
}

func TestEntraFederatedSignIn(t *testing.T) {
	e, f := entraSetup(t)
	resp := entraLogin(t, e, f)
	code, out := entraPost(t, f, resp)
	if code != 200 || out["upn"] != "anna@contoso.se" || out["mfa"] != false {
		t.Fatalf("sign-in with password: %d %v", code, out)
	}

	// A tampered response is not accepted.
	raw, _ := base64.StdEncoding.DecodeString(resp)
	bad := strings.Replace(string(raw), ">anna@contoso.se<", ">bo@contoso.se<", 1)
	if code, out := entraPost(t, f, base64.StdEncoding.EncodeToString([]byte(bad))); code != 400 {
		t.Fatalf("manipulerat svar: %d %v", code, out)
	}

	// With a passkey the sign-in counts as MFA at Microsoft.
	sid := e.srv.store.putSession(Identity{UID: "anna", Number: 10000, Name: "Anna"}, e.srv.now(), sessionTTL, true)
	e.client.Jar.SetCookies(mustURL(e.ts.URL), []*http.Cookie{{Name: sessionCookie, Value: sid, Path: "/"}})
	code, out = entraPost(t, f, entraLogin(t, e, f))
	if code != 200 || out["mfa"] != true {
		t.Fatalf("sign-in with passkey: %d %v", code, out)
	}

	// A blocked account does not get in, even with a valid response.
	if err := f.Client().Block(context.Background(), f.Users["anna@contoso.se"]["id"].(string)); err != nil {
		t.Fatal(err)
	}
	if code, _ := entraPost(t, f, entraLogin(t, e, f)); code != 400 {
		t.Fatalf("blocked account: %d", code)
	}
}

func TestEntraServiceProviderMetadata(t *testing.T) {
	sp := EntraServiceProvider("contoso.se")
	if sp.EntityID != "urn:federation:MicrosoftOnline" || sp.ACSURLs[0] != "https://login.microsoftonline.com/login.srf" {
		t.Fatalf("%+v", sp)
	}
	if err := (Config{Issuer: "https://id.contoso.se", SAML: []SAMLServiceProvider{sp}}).validate(); err != nil {
		t.Fatal(err)
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}
