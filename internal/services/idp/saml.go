package idp

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// SAMLServiceProvider is an app that signs in with SAML 2.0 instead of
// OpenID Connect.
type SAMLServiceProvider struct {
	// EntityID is the app's SAML identity (Issuer in its AuthnRequest).
	EntityID string `json:"entityID"`
	Name     string `json:"name"`
	// ACSURLs are approved addresses for AssertionConsumerService.
	ACSURLs []string `json:"acsURLs"`
	// NameID is "uid" (default) or "email".
	NameID string `json:"nameID,omitempty"`
	// Groups, if set, limits who may sign in.
	Groups []string `json:"groups,omitempty"`
	// EntraDomain makes the response what Microsoft Entra ID requires of a
	// federated domain: NameID is persistent with the username (which is the
	// user's onPremisesImmutableId in the tenant), the attribute IDPEmail is
	// uid@EntraDomain (the user's UPN) and a sign-in with a passkey counts as
	// MFA. NameID is then ignored.
	EntraDomain string `json:"entraDomain,omitempty"`
}

// Microsoft Entra ID (Microsoft 365) as a SAML app; see ADR 0011.
const (
	// EntraEntityID is Entra ID's identity in AuthnRequest and Audience.
	EntraEntityID = "urn:federation:MicrosoftOnline"
	// EntraACS is the address where Entra ID wants the response.
	EntraACS = "https://login.microsoftonline.com/login.srf"
	// entraMFAClaim and entraMultipleAuthn tell Entra ID that the user has
	// already signed in with several factors.
	entraMFAClaim      = "http://schemas.microsoft.com/claims/authnmethodsreferences"
	entraMultipleAuthn = "http://schemas.microsoft.com/claims/multipleauthn"
	nameIDPersistent   = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
)

// EntraServiceProvider is Microsoft 365 as a SAML app for the company's
// domain, so the users sign in to M365 via the identity service.
func EntraServiceProvider(domain string) SAMLServiceProvider {
	return SAMLServiceProvider{EntityID: EntraEntityID, Name: "Microsoft 365", ACSURLs: []string{EntraACS}, EntraDomain: domain}
}

// SAMLEntityID is the identity service's SAML identity (Issuer in the
// responses) for a service with the address issuer.
func SAMLEntityID(issuer string) string { return issuer + "/saml/metadata" }

const (
	samlProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	samlAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	samlMetadata  = "urn:oasis:names:tc:SAML:2.0:metadata"
	bindingPOST   = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	bindingRedir  = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	nameIDUnspec  = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
	nameIDEmail   = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	attrURI       = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
	samlTTL       = 5 * time.Minute
	samlMaxSkew   = 2 * time.Minute
)

// samlPending is an AuthnRequest waiting for the user to sign in.
type samlPending struct {
	sp         SAMLServiceProvider
	requestID  string
	acs        string
	relayState string
	expires    time.Time
}

type samlIdP struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
	sps  map[string]SAMLServiceProvider

	mu      sync.Mutex
	pending map[string]samlPending
}

// GetKeyPair implementerar dsig.X509KeyStore.
func (p *samlIdP) GetKeyPair() (*rsa.PrivateKey, []byte, error) { return p.key, p.cert.Raw, nil }

// loadOrCreateSAMLCert gives a self-signed certificate for the signing key;
// SAML apps trust it via the metadata.
func loadOrCreateSAMLCert(path string, key *rsa.PrivateKey, issuer string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil && c.PublicKey.(*rsa.PublicKey).Equal(&key.PublicKey) {
				return c, nil
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	u, _ := url.Parse(issuer)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: u.Hostname()},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func (s *Server) samlEntityID() string { return SAMLEntityID(s.cfg.Issuer) }

// samlMetadataHandler publishes the IdP metadata the apps read in.
func (s *Server) samlMetadataHandler(w http.ResponseWriter, _ *http.Request) {
	doc := etree.NewDocument()
	doc.CreateProcInst("xml", `version="1.0" encoding="UTF-8"`)
	ed := doc.CreateElement("md:EntityDescriptor")
	ed.CreateAttr("xmlns:md", samlMetadata)
	ed.CreateAttr("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")
	ed.CreateAttr("entityID", s.samlEntityID())
	idp := ed.CreateElement("md:IDPSSODescriptor")
	idp.CreateAttr("protocolSupportEnumeration", samlProtocol)
	idp.CreateAttr("WantAuthnRequestsSigned", "false")
	kd := idp.CreateElement("md:KeyDescriptor")
	kd.CreateAttr("use", "signing")
	kd.CreateElement("ds:KeyInfo").CreateElement("ds:X509Data").CreateElement("ds:X509Certificate").
		SetText(base64.StdEncoding.EncodeToString(s.saml.cert.Raw))
	for _, f := range []string{nameIDUnspec, nameIDEmail, nameIDPersistent} {
		idp.CreateElement("md:NameIDFormat").SetText(f)
	}
	for _, b := range []string{bindingRedir, bindingPOST} {
		sso := idp.CreateElement("md:SingleSignOnService")
		sso.CreateAttr("Binding", b)
		sso.CreateAttr("Location", s.cfg.Issuer+"/saml/sso")
	}
	doc.Indent(2)
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = doc.WriteTo(w)
}

// authnRequest is what we read from the app's AuthnRequest.
type authnRequest struct {
	XMLName     xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnRequest"`
	ID          string   `xml:"ID,attr"`
	Destination string   `xml:"Destination,attr"`
	ACS         string   `xml:"AssertionConsumerServiceURL,attr"`
	Binding     string   `xml:"ProtocolBinding,attr"`
	Issuer      string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
}

func decodeAuthnRequest(r *http.Request) (*authnRequest, string, error) {
	var raw []byte
	var relay string
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			return nil, "", err
		}
		b, err := base64.StdEncoding.DecodeString(r.PostFormValue("SAMLRequest"))
		if err != nil {
			return nil, "", errors.New("SAMLRequest is not base64")
		}
		raw, relay = b, r.PostFormValue("RelayState")
	} else {
		q := r.URL.Query()
		b, err := base64.StdEncoding.DecodeString(q.Get("SAMLRequest"))
		if err != nil {
			return nil, "", errors.New("SAMLRequest is not base64")
		}
		raw, err = io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(b)), 64<<10))
		if err != nil {
			return nil, "", errors.New("SAMLRequest cannot be decompressed")
		}
		relay = q.Get("RelayState")
	}
	var ar authnRequest
	if err := xml.Unmarshal(raw, &ar); err != nil {
		return nil, "", fmt.Errorf("invalid AuthnRequest: %w", err)
	}
	if ar.ID == "" || ar.Issuer == "" {
		return nil, "", errors.New("AuthnRequest has no ID or Issuer")
	}
	if len(relay) > 1024 {
		return nil, "", errors.New("RelayState is too long")
	}
	return &ar, relay, nil
}

// samlSSO receives an AuthnRequest (Redirect or POST), or a return after
// sign-in (?pending=).
func (s *Server) samlSSO(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	var pid string
	if p := r.URL.Query().Get("pending"); p != "" && r.Method == http.MethodGet {
		pid = p
	} else {
		ar, relay, err := decodeAuthnRequest(r)
		if err != nil {
			s.message(w, http.StatusBadRequest, "Invalid sign-in", "The app sent an invalid SAML request.")
			s.log.Warn("invalid SAML request", "error", err)
			return
		}
		sp, ok := s.saml.sps[ar.Issuer]
		if !ok {
			s.message(w, http.StatusBadRequest, "Unknown app", "The app that sent you here is not registered with the identity service.")
			return
		}
		acs := ar.ACS
		if acs == "" {
			acs = sp.ACSURLs[0]
		}
		if !contains(sp.ACSURLs, acs) {
			s.message(w, http.StatusBadRequest, "Invalid address", "The app asked to send you back to an address that is not approved.")
			return
		}
		if ar.Binding != "" && ar.Binding != bindingPOST {
			s.message(w, http.StatusBadRequest, "Not supported", "The app asked for a response binding that is not supported (only HTTP-POST).")
			return
		}
		pid = randomID()
		s.saml.mu.Lock()
		for k, v := range s.saml.pending {
			if now.After(v.expires) {
				delete(s.saml.pending, k)
			}
		}
		s.saml.pending[pid] = samlPending{sp: sp, requestID: ar.ID, acs: acs, relayState: relay, expires: now.Add(10 * time.Minute)}
		s.saml.mu.Unlock()
	}
	s.saml.mu.Lock()
	pend, ok := s.saml.pending[pid]
	s.saml.mu.Unlock()
	if !ok || now.After(pend.expires) {
		s.message(w, http.StatusBadRequest, "The sign-in has expired", "Go back to the app and try again.")
		return
	}
	req := authRequest{SAML: pid}
	if ck, err := r.Cookie(sessionCookie); err == nil {
		if ss, ok := s.store.session(ck.Value, now); ok {
			if s.mustEnroll(ss.Identity.UID) {
				s.enrollPage(w, req, true)
				return
			}
			s.samlRespond(w, pid, pend, ss)
			return
		}
	}
	s.loginPage(w, http.StatusOK, s.store.putRequest(req, now), s.appFor(req), "", "")
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// samlRespond sends a signed Response to the app via a form that
// skickas automatiskt.
func (s *Server) samlRespond(w http.ResponseWriter, pid string, p samlPending, ss session) {
	id := ss.Identity
	c := Client{Name: p.sp.Name, Groups: p.sp.Groups}
	if !c.allows(id.Groups) {
		s.message(w, http.StatusForbidden, "Access denied", "Your account does not have access to "+p.sp.Name+". Contact IT.")
		return
	}
	s.saml.mu.Lock()
	delete(s.saml.pending, pid)
	s.saml.mu.Unlock()
	resp, err := s.samlResponse(p, id, ss.AuthTime, ss.Passkey)
	if err != nil {
		s.log.Error("could not create SAML response", "error", err)
		s.message(w, http.StatusInternalServerError, "Something went wrong", "The sign-in could not be completed.")
		return
	}
	s.log.Info("SAML sign-in", "user", id.UID, "app", p.sp.EntityID)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = templates.ExecuteTemplate(w, "samlpost.html", map[string]string{
		"Base": s.base, "ACS": p.acs, "SAMLResponse": base64.StdEncoding.EncodeToString(resp), "RelayState": p.relayState,
	})
}

func samlID() string { return "_" + strings.ReplaceAll(randomID(), "-", "x") }

func samlTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// samlResponse builds and signs the response. The assertion is signed (enveloped,
// exclusive canonicalisation, RSA-SHA256), which all common SAML apps accept.
func (s *Server) samlResponse(p samlPending, id Identity, authTime time.Time, passkey bool) ([]byte, error) {
	now := s.now()
	issuer := s.samlEntityID()
	doc := etree.NewDocument()
	resp := doc.CreateElement("samlp:Response")
	resp.CreateAttr("xmlns:samlp", samlProtocol)
	resp.CreateAttr("xmlns:saml", samlAssertion)
	resp.CreateAttr("ID", samlID())
	resp.CreateAttr("Version", "2.0")
	resp.CreateAttr("IssueInstant", samlTime(now))
	resp.CreateAttr("Destination", p.acs)
	resp.CreateAttr("InResponseTo", p.requestID)
	resp.CreateElement("saml:Issuer").SetText(issuer)
	resp.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")

	a := etree.NewElement("saml:Assertion")
	a.CreateAttr("xmlns:saml", samlAssertion)
	a.CreateAttr("ID", samlID())
	a.CreateAttr("Version", "2.0")
	a.CreateAttr("IssueInstant", samlTime(now))
	a.CreateElement("saml:Issuer").SetText(issuer)
	subj := a.CreateElement("saml:Subject")
	nid := subj.CreateElement("saml:NameID")
	switch {
	case p.sp.EntraDomain != "":
		nid.CreateAttr("Format", nameIDPersistent)
		nid.SetText(id.UID)
	case p.sp.NameID == "email" && id.Mail != "":
		nid.CreateAttr("Format", nameIDEmail)
		nid.SetText(id.Mail)
	default:
		nid.CreateAttr("Format", nameIDUnspec)
		nid.SetText(id.UID)
	}
	sc := subj.CreateElement("saml:SubjectConfirmation")
	sc.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	scd := sc.CreateElement("saml:SubjectConfirmationData")
	scd.CreateAttr("InResponseTo", p.requestID)
	scd.CreateAttr("NotOnOrAfter", samlTime(now.Add(samlTTL)))
	scd.CreateAttr("Recipient", p.acs)
	cond := a.CreateElement("saml:Conditions")
	cond.CreateAttr("NotBefore", samlTime(now.Add(-samlMaxSkew)))
	cond.CreateAttr("NotOnOrAfter", samlTime(now.Add(samlTTL)))
	cond.CreateElement("saml:AudienceRestriction").CreateElement("saml:Audience").SetText(p.sp.EntityID)
	as := a.CreateElement("saml:AuthnStatement")
	as.CreateAttr("AuthnInstant", samlTime(authTime))
	as.CreateAttr("SessionIndex", samlID())
	as.CreateAttr("SessionNotOnOrAfter", samlTime(authTime.Add(sessionTTL)))
	as.CreateElement("saml:AuthnContext").CreateElement("saml:AuthnContextClassRef").
		SetText("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")
	st := a.CreateElement("saml:AttributeStatement")
	attr := func(name string, values ...string) {
		if len(values) == 0 || (len(values) == 1 && values[0] == "") {
			return
		}
		at := st.CreateElement("saml:Attribute")
		at.CreateAttr("Name", name)
		at.CreateAttr("NameFormat", attrURI)
		for _, v := range values {
			at.CreateElement("saml:AttributeValue").SetText(v)
		}
	}
	attr("uid", id.UID)
	attr("email", id.Mail)
	attr("displayName", id.Name)
	attr("givenName", id.GivenName)
	attr("sn", id.Surname)
	attr("groups", id.Groups...)
	if p.sp.EntraDomain != "" {
		attr("IDPEmail", id.UID+"@"+p.sp.EntraDomain)
		if passkey {
			attr(entraMFAClaim, entraMultipleAuthn)
		}
	}

	ctx := dsig.NewDefaultSigningContext(s.saml)
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		return nil, err
	}
	sig, err := ctx.ConstructSignature(a, true)
	if err != nil {
		return nil, err
	}
	// The schema requires the signature directly after Issuer.
	a.InsertChildAt(1, sig)
	resp.AddChild(a)
	return doc.WriteToBytes()
}
