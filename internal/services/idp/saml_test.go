package idp

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"html"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
)

const spEntity = "https://wiki.exempel.se/saml/metadata"
const spACS = "https://wiki.exempel.se/saml/acs"

func samlSetup(t *testing.T, groups ...string) (*env, *saml.ServiceProvider) {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	srv, err := NewServer(Config{Issuer: ts.URL, Company: "Exempel AB", SAML: []SAMLServiceProvider{
		{EntityID: spEntity, Name: "Wikin", ACSURLs: []string{spACS}, NameID: "email", Groups: groups},
	}}, fakeDir{"anna": {password: "right-password"}}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv.Handler()
	jar, _ := cookiejar.New(nil)
	c := ts.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	e := &env{t: t, srv: srv, ts: ts, client: c}

	// The app reads in the identity service's metadata, like a real SAML app.
	var md saml.EntityDescriptor
	if err := xml.Unmarshal([]byte(body(e.get("/saml/metadata"))), &md); err != nil {
		t.Fatal(err)
	}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wiki"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	acs, _ := url.Parse(spACS)
	mdURL, _ := url.Parse(spEntity)
	sp := &saml.ServiceProvider{EntityID: spEntity, Key: key, Certificate: cert, AcsURL: *acs, MetadataURL: *mdURL, IDPMetadata: &md}
	return e, sp
}

// samlLogin starts a sign-in from the app and returns the page to send to
// the app, or another response.
func samlLogin(t *testing.T, e *env, sp *saml.ServiceProvider, post bool) (*saml.AuthnRequest, *http.Response) {
	t.Helper()
	binding := saml.HTTPRedirectBinding
	if post {
		binding = saml.HTTPPostBinding
	}
	ar, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(binding), binding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	var r *http.Response
	if post {
		doc, _ := xml.Marshal(ar)
		r, err = e.client.PostForm(e.ts.URL+"/saml/sso", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(doc)}, "RelayState": {"/sida"}})
	} else {
		u, _ := ar.Redirect("/sida", sp)
		r, err = e.client.Get(u.String())
	}
	if err != nil {
		t.Fatal(err)
	}
	page := body(r)
	if req := reqRE(page); req != "" {
		if !strings.Contains(page, "Wikin") {
			t.Fatal("the sign-in page does not say which app it is for")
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
		if loc := r.Header.Get("Location"); r.StatusCode == http.StatusFound {
			r = e.get(strings.TrimPrefix(loc, e.ts.URL))
		}
		return ar, r
	}
	r.Body = httpBody(page)
	return ar, r
}

func httpBody(s string) *readCloser { return &readCloser{strings.NewReader(s)} }

type readCloser struct{ *strings.Reader }

func (readCloser) Close() error { return nil }

func formValue(page, name string) string {
	i := strings.Index(page, `name="`+name+`" value="`)
	if i < 0 {
		return ""
	}
	rest := page[i+len(`name="`+name+`" value="`):]
	return html.UnescapeString(rest[:strings.IndexByte(rest, '"')])
}

func TestSAMLLoginValidatedByServiceProvider(t *testing.T) {
	e, sp := samlSetup(t)
	for _, post := range []bool{false, true} {
		ar, r := samlLogin(t, e, sp, post)
		page := body(r)
		if !strings.Contains(page, `action="`+spACS+`"`) {
			t.Fatalf("post=%v: no form to the app: %d %s", post, r.StatusCode, page)
		}
		if formValue(page, "RelayState") != "/sida" {
			t.Fatalf("RelayState: %q", formValue(page, "RelayState"))
		}
		req := httptest.NewRequest("POST", spACS, strings.NewReader(url.Values{"SAMLResponse": {formValue(page, "SAMLResponse")}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_ = req.ParseForm()
		a, err := sp.ParseResponse(req, []string{ar.ID})
		if err != nil {
			if ie, ok := err.(*saml.InvalidResponseError); ok {
				t.Fatalf("post=%v: the app did not accept the response: %v", post, ie.PrivateErr)
			}
			t.Fatal(err)
		}
		if a.Subject.NameID.Value != "anna@exempel.se" {
			t.Fatalf("NameID: %q", a.Subject.NameID.Value)
		}
		got := map[string][]string{}
		for _, st := range a.AttributeStatements {
			for _, at := range st.Attributes {
				for _, v := range at.Values {
					got[at.Name] = append(got[at.Name], v.Value)
				}
			}
		}
		if got["uid"][0] != "anna" || got["groups"][0] != "ekonomi" || got["displayName"][0] != "Anna Svensson" {
			t.Fatalf("attribut: %v", got)
		}
	}
	// The response to another app (wrong audience) is not accepted.
	ar, r := samlLogin(t, e, sp, false)
	page := body(r)
	other := *sp
	other.EntityID = "https://annan.exempel.se/saml/metadata"
	req := httptest.NewRequest("POST", spACS, strings.NewReader(url.Values{"SAMLResponse": {formValue(page, "SAMLResponse")}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = req.ParseForm()
	if _, err := other.ParseResponse(req, []string{ar.ID}); err == nil {
		t.Fatal("the response was accepted by the wrong app")
	}
	// A tampered response is not accepted.
	raw, _ := base64.StdEncoding.DecodeString(formValue(page, "SAMLResponse"))
	tampered := bytes.Replace(raw, []byte(">anna<"), []byte(">admin<"), 1)
	req = httptest.NewRequest("POST", spACS, strings.NewReader(url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(tampered)}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = req.ParseForm()
	if _, err := sp.ParseResponse(req, []string{ar.ID}); err == nil {
		t.Fatal("tampered response accepted")
	}
}

func TestSAMLRejectsUnknownAppAndACS(t *testing.T) {
	e, sp := samlSetup(t)
	send := func(issuer, acs string) int {
		doc := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" AssertionConsumerServiceURL="` + acs + `"><saml:Issuer>` + issuer + `</saml:Issuer></samlp:AuthnRequest>`
		var buf bytes.Buffer
		fw, _ := flate.NewWriter(&buf, flate.DefaultCompression)
		_, _ = fw.Write([]byte(doc))
		_ = fw.Close()
		r := e.get("/saml/sso?" + url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(buf.Bytes())}}.Encode())
		_ = body(r)
		return r.StatusCode
	}
	if code := send("https://okand.se", spACS); code != 400 {
		t.Fatalf("unknown app: %d", code)
	}
	if code := send(spEntity, "https://elak.se/acs"); code != 400 {
		t.Fatalf("foreign ACS: %d", code)
	}
	if code := send(spEntity, spACS); code != 200 {
		t.Fatalf("right request: %d", code)
	}
	if r := e.get("/saml/sso?SAMLRequest=not-base64!"); r.StatusCode != 400 {
		t.Fatalf("broken request: %d", r.StatusCode)
	}
	_ = sp
}

func TestSAMLGroupRestriction(t *testing.T) {
	e, sp := samlSetup(t, "ledning")
	_, r := samlLogin(t, e, sp, false)
	if page := body(r); r.StatusCode != http.StatusForbidden || strings.Contains(page, "SAMLResponse") {
		t.Fatalf("anna borde nekas: %d", r.StatusCode)
	}
}
