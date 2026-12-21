// Package idp is the company's identity service: an OpenID Connect provider
// that lets the users sign in once and then reach all apps.
// Users and groups come from the directory (LDAP).
//
// The supported flow is authorization code with PKCE (RFC 7636). ID tokens and
// access tokens are JWTs signed with RS256, which all OIDC clients handle.
package idp

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Config is the service's configuration.
type Config struct {
	// Issuer is the service's public address, for example https://id.exempel.se.
	Issuer string `json:"issuer"`
	// Listen is the HTTPS address, default ":443". The certificate is read from
	// tls.crt and tls.key.
	Listen string `json:"listen,omitempty"`
	// Company is shown on the sign-in page.
	Company string `json:"company,omitempty"`
	// MailDomain gives users without an e-mail address in the directory the
	// address username@MailDomain in apps that require one (the GitLab interface).
	MailDomain string `json:"mailDomain,omitempty"`
	// LDAP is the directory, for example ldaps://ldap.exempel.se:636. The CA for
	// LDAPS is read from ca.crt.
	LDAP string `json:"ldap"`
	// BaseDN is the directory's base, for example dc=exempel,dc=se.
	BaseDN string `json:"baseDN"`
	// LDAPBindDN and LDAPBindPassword are the service account used to look up
	// users who sign in with a passkey.
	LDAPBindDN       string `json:"ldapBindDN,omitempty"`
	LDAPBindPassword string `json:"ldapBindPassword,omitempty"`
	// RequirePasskeys means passwords can only be used to create the first
	// passkey. After that the user signs in with a passkey only.
	RequirePasskeys bool `json:"requirePasskeys,omitempty"`
	// Clients are the apps that may sign users in.
	Clients []Client `json:"clients,omitempty"`
	// SAML are apps that sign in with SAML 2.0.
	SAML []SAMLServiceProvider `json:"saml,omitempty"`
}

// Client is an app that uses the identity service.
type Client struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// SecretSHA256 is the hex-encoded SHA-256 of the client secret. Empty means a
	// public client (for example an app in the browser), which must use PKCE.
	SecretSHA256 string   `json:"secretSHA256,omitempty"`
	RedirectURIs []string `json:"redirectURIs"`
	// Groups limits which users may sign in to the app. An empty list means
	// everyone.
	Groups []string `json:"groups,omitempty"`
	// GitLab lets the app sign in as against GitLab (OAuth 2 without
	// openid, the user from /api/v4/user). Mattermost Team Edition can
	// only sign in that way.
	GitLab bool `json:"gitlab,omitempty"`
}

// HashSecret gives the value for Client.SecretSHA256.
func HashSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return fmt.Sprintf("%x", h)
}

func (c Client) public() bool { return c.SecretSHA256 == "" }

func (c Client) checkSecret(secret string) bool {
	if c.public() {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(HashSecret(secret)), []byte(strings.ToLower(c.SecretSHA256))) == 1
}

func (c Client) allowsRedirect(uri string) bool {
	for _, r := range c.RedirectURIs {
		if r == uri {
			return true
		}
	}
	return false
}

func (c Client) allows(groups []string) bool {
	if len(c.Groups) == 0 {
		return true
	}
	for _, g := range groups {
		for _, want := range c.Groups {
			if g == want {
				return true
			}
		}
	}
	return false
}

func (c Config) validate() error {
	var errs []error
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(c.Issuer, "/") {
		errs = append(errs, fmt.Errorf("issuer %q must be an https address without a trailing slash", c.Issuer))
	}
	seen := map[string]bool{}
	for _, cl := range c.Clients {
		if cl.ID == "" || seen[cl.ID] {
			errs = append(errs, fmt.Errorf("client id %q is missing or appears twice", cl.ID))
		}
		seen[cl.ID] = true
		if len(cl.RedirectURIs) == 0 {
			errs = append(errs, fmt.Errorf("the client %s has no redirectURIs", cl.ID))
		}
		for _, r := range cl.RedirectURIs {
			if ru, err := url.Parse(r); err != nil || ru.Scheme == "" || ru.Host == "" || ru.Fragment != "" {
				errs = append(errs, fmt.Errorf("the client %s has an invalid redirect address %q", cl.ID, r))
			}
		}
	}
	seenSP := map[string]bool{}
	for _, sp := range c.SAML {
		if sp.EntityID == "" || seenSP[sp.EntityID] {
			errs = append(errs, fmt.Errorf("the SAML app's entityID %q is missing or appears twice", sp.EntityID))
		}
		seenSP[sp.EntityID] = true
		if len(sp.ACSURLs) == 0 {
			errs = append(errs, fmt.Errorf("the SAML app %s has no acsURLs", sp.EntityID))
		}
		for _, a := range sp.ACSURLs {
			if u, err := url.Parse(a); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				errs = append(errs, fmt.Errorf("the SAML app %s has an invalid acs address %q", sp.EntityID, a))
			}
		}
		if sp.NameID != "" && sp.NameID != "uid" && sp.NameID != "email" {
			errs = append(errs, fmt.Errorf("the SAML app %s: nameID must be uid or email", sp.EntityID))
		}
	}
	return errors.Join(errs...)
}
