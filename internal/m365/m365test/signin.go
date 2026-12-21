package m365test

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// EntraEntityID is Entra ID's SAML identity.
const EntraEntityID = "urn:federation:MicrosoftOnline"

// SignInURL is the tenant's equivalent of
// https://login.microsoftonline.com/login.srf, where the identity service
// sends the SAML response.
func (f *Tenant) SignInURL() string { return f.srv.URL + "/login.srf" }

// AuthnRequest is a SAML AuthnRequest such as Entra ID sends to a
// federated domain's identity service (HTTP-POST, base64).
func (f *Tenant) AuthnRequest(id string) string {
	doc := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="` + id + `" Version="2.0" IssueInstant="` +
		time.Now().UTC().Format(time.RFC3339) + `"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">` + EntraEntityID +
		`</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"/></samlp:AuthnRequest>`
	return base64.StdEncoding.EncodeToString([]byte(doc))
}

func (f *Tenant) federated(upn string) bool {
	_, dom, _ := strings.Cut(upn, "@")
	return f.Federation[dom] != nil
}

// signIn does what Entra ID does with a SAML response from a federated domain:
// checks the signature against the domain's certificate, issuer, recipient,
// times and that NameID and IDPEmail point to the same active user.
func (f *Tenant) signIn(r *http.Request) (upn string, mfa bool, err error) {
	if err := r.ParseForm(); err != nil {
		return "", false, err
	}
	raw, err := base64.StdEncoding.DecodeString(r.PostFormValue("SAMLResponse"))
	if err != nil {
		return "", false, errors.New("SAMLResponse is not base64")
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		return "", false, err
	}
	resp := doc.Root()
	if resp == nil || resp.Tag != "Response" {
		return "", false, errors.New("no Response")
	}
	if sc := resp.FindElement("./Status/StatusCode"); sc == nil || sc.SelectAttrValue("Value", "") != "urn:oasis:names:tc:SAML:2.0:status:Success" {
		return "", false, errors.New("the sign-in failed at the identity service")
	}
	if d := resp.SelectAttrValue("Destination", ""); d != f.SignInURL() {
		return "", false, fmt.Errorf("wrong Destination %q", d)
	}
	assertion := resp.FindElement("./Assertion")
	if assertion == nil {
		return "", false, errors.New("no Assertion")
	}
	issuer := assertion.FindElement("./Issuer")
	if issuer == nil {
		return "", false, errors.New("no Issuer")
	}
	var domain string
	var fed map[string]any
	for d, cfg := range f.Federation {
		if cfg["issuerUri"] == issuer.Text() {
			domain, fed = d, cfg
		}
	}
	if fed == nil {
		return "", false, fmt.Errorf("no domain is federated to %q", issuer.Text())
	}
	if fed["preferredAuthenticationProtocol"] != "saml" {
		return "", false, errors.New("the domain is not federated with SAML")
	}
	der, err := base64.StdEncoding.DecodeString(fmt.Sprint(fed["signingCertificate"]))
	if err != nil {
		return "", false, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", false, fmt.Errorf("the domain's certificate: %w", err)
	}
	vc := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	vc.Clock = dsig.NewFakeClockAt(time.Now())
	signed, err := vc.Validate(assertion)
	if err != nil {
		return "", false, fmt.Errorf("the signature is not accepted: %w", err)
	}

	now := time.Now()
	cond := signed.FindElement("./Conditions")
	if cond == nil {
		return "", false, errors.New("no Conditions")
	}
	nb, _ := time.Parse(time.RFC3339, cond.SelectAttrValue("NotBefore", ""))
	na, _ := time.Parse(time.RFC3339, cond.SelectAttrValue("NotOnOrAfter", ""))
	if now.Before(nb) || !now.Before(na) {
		return "", false, errors.New("the response is too old or too new")
	}
	if a := signed.FindElement("./Conditions/AudienceRestriction/Audience"); a == nil || a.Text() != EntraEntityID {
		return "", false, errors.New("wrong Audience")
	}
	if rc := signed.FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData"); rc == nil || rc.SelectAttrValue("Recipient", "") != f.SignInURL() {
		return "", false, errors.New("wrong Recipient")
	}
	nid := signed.FindElement("./Subject/NameID")
	if nid == nil || nid.SelectAttrValue("Format", "") != "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" {
		return "", false, errors.New("NameID must be persistent")
	}
	attrs := map[string]string{}
	for _, at := range signed.FindElements("./AttributeStatement/Attribute") {
		if v := at.FindElement("./AttributeValue"); v != nil {
			attrs[at.SelectAttrValue("Name", "")] = v.Text()
		}
	}
	upn = attrs["IDPEmail"]
	if !strings.HasSuffix(upn, "@"+domain) {
		return "", false, fmt.Errorf("IDPEmail %q does not belong to %s", upn, domain)
	}
	u := f.Users[upn]
	if u == nil {
		return "", false, fmt.Errorf("the user %s does not exist", upn)
	}
	if u["onPremisesImmutableId"] != nid.Text() {
		return "", false, fmt.Errorf("NameID %q does not match the user's ImmutableID %v", nid.Text(), u["onPremisesImmutableId"])
	}
	if u["accountEnabled"] != true {
		return "", false, errors.New("the account is blocked")
	}
	return upn, attrs["http://schemas.microsoft.com/claims/authnmethodsreferences"] == "http://schemas.microsoft.com/claims/multipleauthn", nil
}
