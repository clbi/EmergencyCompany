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

// EntraEntityID är Entra ID:s SAML-identitet.
const EntraEntityID = "urn:federation:MicrosoftOnline"

// SignInURL är tenantens motsvarighet till
// https://login.microsoftonline.com/login.srf, dit identitetstjänsten
// skickar SAML-svaret.
func (f *Tenant) SignInURL() string { return f.srv.URL + "/login.srf" }

// AuthnRequest är en SAML AuthnRequest som den Entra ID skickar till en
// federerad domäns identitetstjänst (HTTP-POST, base64).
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

// signIn gör det Entra ID gör med ett SAML-svar från en federerad domän:
// kontrollerar signaturen mot domänens certifikat, utfärdare, mottagare,
// tider och att NameID och IDPEmail pekar ut samma aktiva användare.
func (f *Tenant) signIn(r *http.Request) (upn string, mfa bool, err error) {
	if err := r.ParseForm(); err != nil {
		return "", false, err
	}
	raw, err := base64.StdEncoding.DecodeString(r.PostFormValue("SAMLResponse"))
	if err != nil {
		return "", false, errors.New("SAMLResponse är inte base64")
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		return "", false, err
	}
	resp := doc.Root()
	if resp == nil || resp.Tag != "Response" {
		return "", false, errors.New("inget Response")
	}
	if sc := resp.FindElement("./Status/StatusCode"); sc == nil || sc.SelectAttrValue("Value", "") != "urn:oasis:names:tc:SAML:2.0:status:Success" {
		return "", false, errors.New("inloggningen misslyckades hos identitetstjänsten")
	}
	if d := resp.SelectAttrValue("Destination", ""); d != f.SignInURL() {
		return "", false, fmt.Errorf("fel Destination %q", d)
	}
	assertion := resp.FindElement("./Assertion")
	if assertion == nil {
		return "", false, errors.New("ingen Assertion")
	}
	issuer := assertion.FindElement("./Issuer")
	if issuer == nil {
		return "", false, errors.New("ingen Issuer")
	}
	var domain string
	var fed map[string]any
	for d, cfg := range f.Federation {
		if cfg["issuerUri"] == issuer.Text() {
			domain, fed = d, cfg
		}
	}
	if fed == nil {
		return "", false, fmt.Errorf("ingen domän är federerad till %q", issuer.Text())
	}
	if fed["preferredAuthenticationProtocol"] != "saml" {
		return "", false, errors.New("domänen är inte federerad med SAML")
	}
	der, err := base64.StdEncoding.DecodeString(fmt.Sprint(fed["signingCertificate"]))
	if err != nil {
		return "", false, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", false, fmt.Errorf("domänens certifikat: %w", err)
	}
	vc := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	vc.Clock = dsig.NewFakeClockAt(time.Now())
	signed, err := vc.Validate(assertion)
	if err != nil {
		return "", false, fmt.Errorf("signaturen godtas inte: %w", err)
	}

	now := time.Now()
	cond := signed.FindElement("./Conditions")
	if cond == nil {
		return "", false, errors.New("inga Conditions")
	}
	nb, _ := time.Parse(time.RFC3339, cond.SelectAttrValue("NotBefore", ""))
	na, _ := time.Parse(time.RFC3339, cond.SelectAttrValue("NotOnOrAfter", ""))
	if now.Before(nb) || !now.Before(na) {
		return "", false, errors.New("svaret är för gammalt eller för nytt")
	}
	if a := signed.FindElement("./Conditions/AudienceRestriction/Audience"); a == nil || a.Text() != EntraEntityID {
		return "", false, errors.New("fel Audience")
	}
	if rc := signed.FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData"); rc == nil || rc.SelectAttrValue("Recipient", "") != f.SignInURL() {
		return "", false, errors.New("fel Recipient")
	}
	nid := signed.FindElement("./Subject/NameID")
	if nid == nil || nid.SelectAttrValue("Format", "") != "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" {
		return "", false, errors.New("NameID ska vara persistent")
	}
	attrs := map[string]string{}
	for _, at := range signed.FindElements("./AttributeStatement/Attribute") {
		if v := at.FindElement("./AttributeValue"); v != nil {
			attrs[at.SelectAttrValue("Name", "")] = v.Text()
		}
	}
	upn = attrs["IDPEmail"]
	if !strings.HasSuffix(upn, "@"+domain) {
		return "", false, fmt.Errorf("IDPEmail %q hör inte till %s", upn, domain)
	}
	u := f.Users[upn]
	if u == nil {
		return "", false, fmt.Errorf("användaren %s finns inte", upn)
	}
	if u["onPremisesImmutableId"] != nid.Text() {
		return "", false, fmt.Errorf("NameID %q stämmer inte med användarens ImmutableID %v", nid.Text(), u["onPremisesImmutableId"])
	}
	if u["accountEnabled"] != true {
		return "", false, errors.New("kontot är spärrat")
	}
	return upn, attrs["http://schemas.microsoft.com/claims/authnmethodsreferences"] == "http://schemas.microsoft.com/claims/multipleauthn", nil
}
