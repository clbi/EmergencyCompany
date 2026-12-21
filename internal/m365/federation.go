package m365

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// Federation is the identity service the company's domain is federated to, so
// that the users sign in to Microsoft 365 with their passkey (SAML 2.0).
type Federation struct {
	// DisplayName is shown by Microsoft, for example the company's name.
	DisplayName string
	// IssuerURI is the identity service's SAML identity (Issuer in the responses).
	IssuerURI string
	// SignInURI receives Microsoft's AuthnRequest (HTTP-POST).
	SignInURI string
	// SignOutURI is where Microsoft sends the user at sign-out.
	SignOutURI string
	// SigningCert is the identity service's signing certificate (DER).
	SigningCert []byte
}

// federationConfig is an internalDomainFederation in Graph.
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
		// The identity service says when the sign-in was with a passkey; then
		// Microsoft does not ask for a second factor.
		MFABehavior: "acceptIfMfaDoneByFederatedIdp",
		// The identity service has no "sign in again" function to ask for.
		PromptLogin: "disabled",
	}, nil
}

func (c *Client) federationConfigs(ctx context.Context, domain string) ([]federationConfig, error) {
	return list[federationConfig](ctx, c, "/domains/"+url.PathEscape(domain)+"/federationConfiguration")
}

// Federate makes the domain federated to the identity service, or updates
// an existing federation (for example with a new certificate). Users
// in the domain must have onPremisesImmutableId set to their user name
// (SyncUsers does that) to be able to sign in.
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

// Federated says whether the domain is federated.
func (c *Client) Federated(ctx context.Context, domain string) (bool, error) {
	have, err := c.federationConfigs(ctx, domain)
	return len(have) > 0, err
}

// Unfederate removes the federation, so that the domain is managed by
// Microsoft again. The users then sign in with passwords in Microsoft 365,
// and need new passwords since they have none there.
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
