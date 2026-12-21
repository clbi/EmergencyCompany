package m365

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// Federation är identitetstjänsten som företagets domän federeras till, så
// att användarna loggar in i Microsoft 365 med sin passkey (SAML 2.0).
type Federation struct {
	// DisplayName visas av Microsoft, till exempel företagets namn.
	DisplayName string
	// IssuerURI är identitetstjänstens SAML-identitet (Issuer i svaren).
	IssuerURI string
	// SignInURI tar emot Microsofts AuthnRequest (HTTP-POST).
	SignInURI string
	// SignOutURI är dit Microsoft skickar användaren vid utloggning.
	SignOutURI string
	// SigningCert är identitetstjänstens signeringscertifikat (DER).
	SigningCert []byte
}

// federationConfig är en internalDomainFederation i Graph.
type federationConfig struct {
	ODataType          string `json:"@odata.type,omitempty"`
	ID                 string `json:"id,omitempty"`
	DisplayName        string `json:"displayName"`
	IssuerURI          string `json:"issuerUri"`
	PassiveSignInURI   string `json:"passiveSignInUri"`
	SignOutURI         string `json:"signOutUri"`
	SigningCertificate string `json:"signingCertificate"`
	Protocol           string `json:"preferredAuthenticationProtocol"`
	MFABehavior        string `json:"federatedIdpMfaBehavior"`
	PromptLogin        string `json:"promptLoginBehavior"`
}

func (f Federation) config() (federationConfig, error) {
	for name, v := range map[string]string{"issuerUri": f.IssuerURI, "passiveSignInUri": f.SignInURI, "signOutUri": f.SignOutURI} {
		if u, err := url.Parse(v); err != nil || u.Scheme == "" || u.Host == "" {
			return federationConfig{}, fmt.Errorf("federation: invalid %s %q", name, v)
		}
	}
	if len(f.SigningCert) == 0 {
		return federationConfig{}, errors.New("federation: signing certificate is missing")
	}
	return federationConfig{
		DisplayName:        f.DisplayName,
		IssuerURI:          f.IssuerURI,
		PassiveSignInURI:   f.SignInURI,
		SignOutURI:         f.SignOutURI,
		SigningCertificate: base64.StdEncoding.EncodeToString(f.SigningCert),
		Protocol:           "saml",
		// Identitetstjänsten säger när inloggningen var med passkey; då
		// frågar inte Microsoft efter en andra faktor.
		MFABehavior: "acceptIfMfaDoneByFederatedIdp",
		// Identitetstjänsten har ingen "logga in igen"-funktion att be om.
		PromptLogin: "disabled",
	}, nil
}

func (c *Client) federationConfigs(ctx context.Context, domain string) ([]federationConfig, error) {
	return list[federationConfig](ctx, c, "/domains/"+url.PathEscape(domain)+"/federationConfiguration")
}

// Federate gör domänen federerad till identitetstjänsten, eller uppdaterar
// en befintlig federation (till exempel med ett nytt certifikat). Användare
// i domänen måste ha onPremisesImmutableId satt till sitt användarnamn
// (SyncUsers gör det) för att kunna logga in.
func (c *Client) Federate(ctx context.Context, domain string, f Federation) error {
	want, err := f.config()
	if err != nil {
		return err
	}
	have, err := c.federationConfigs(ctx, domain)
	if err != nil {
		return fmt.Errorf("read the domain's federation: %w", err)
	}
	if len(have) > 0 {
		if err := c.Do(ctx, http.MethodPatch, "/domains/"+url.PathEscape(domain)+"/federationConfiguration/"+url.PathEscape(have[0].ID), want, nil); err != nil {
			return fmt.Errorf("update the domain's federation: %w", err)
		}
		return nil
	}
	want.ODataType = "#microsoft.graph.internalDomainFederation"
	if err := c.Do(ctx, http.MethodPost, "/domains/"+url.PathEscape(domain)+"/federationConfiguration", want, nil); err != nil {
		return fmt.Errorf("federate the domain %s: %w", domain, err)
	}
	return nil
}

// Federated säger om domänen är federerad.
func (c *Client) Federated(ctx context.Context, domain string) (bool, error) {
	have, err := c.federationConfigs(ctx, domain)
	return len(have) > 0, err
}

// Unfederate tar bort federationen, så att domänen blir hanterad av
// Microsoft igen. Användarna loggar då in med lösenord i Microsoft 365,
// och behöver nya lösenord eftersom de inte har några där.
func (c *Client) Unfederate(ctx context.Context, domain string) error {
	have, err := c.federationConfigs(ctx, domain)
	if err != nil {
		return err
	}
	for _, h := range have {
		if err := c.Do(ctx, http.MethodDelete, "/domains/"+url.PathEscape(domain)+"/federationConfiguration/"+url.PathEscape(h.ID), nil, nil); err != nil {
			return fmt.Errorf("remove the domain's federation: %w", err)
		}
	}
	return nil
}
