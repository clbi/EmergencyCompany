// Package idp är företagets identitetstjänst: en OpenID Connect-leverantör
// som låter användarna logga in en gång och sedan komma åt alla appar.
// Användare och grupper kommer från katalogen (LDAP).
//
// Flödet som stöds är authorization code med PKCE (RFC 7636). ID-token och
// åtkomsttoken är JWT signerade med RS256, som alla OIDC-klienter klarar.
package idp

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Config är tjänstens konfiguration.
type Config struct {
	// Issuer är tjänstens publika adress, till exempel https://id.exempel.se.
	Issuer string `json:"issuer"`
	// Listen är HTTPS-adressen, standard ":443". Certifikatet läses från
	// tls.crt och tls.key.
	Listen string `json:"listen,omitempty"`
	// Company visas på inloggningssidan.
	Company string `json:"company,omitempty"`
	// MailDomain ger användare utan e-postadress i katalogen adressen
	// användarnamn@MailDomain i appar som kräver en (GitLab-gränssnittet).
	MailDomain string `json:"mailDomain,omitempty"`
	// LDAP är katalogen, till exempel ldaps://ldap.exempel.se:636. CA:n för
	// LDAPS läses från ca.crt.
	LDAP string `json:"ldap"`
	// BaseDN är katalogens bas, till exempel dc=exempel,dc=se.
	BaseDN string `json:"baseDN"`
	// LDAPBindDN och LDAPBindPassword är tjänstekontot som används för att
	// slå upp användare som loggar in med passkey.
	LDAPBindDN       string `json:"ldapBindDN,omitempty"`
	LDAPBindPassword string `json:"ldapBindPassword,omitempty"`
	// RequirePasskeys gör att lösenord bara kan användas för att skapa den
	// första passkeyn. Därefter loggar användaren bara in med passkey.
	RequirePasskeys bool `json:"requirePasskeys,omitempty"`
	// Clients är apparna som får logga in användare.
	Clients []Client `json:"clients,omitempty"`
	// SAML är appar som loggar in med SAML 2.0.
	SAML []SAMLServiceProvider `json:"saml,omitempty"`
}

// Client är en app som använder identitetstjänsten.
type Client struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// SecretSHA256 är hex-kodad SHA-256 av klienthemligheten. Tom betyder en
	// publik klient (till exempel en app i webbläsaren), som måste använda PKCE.
	SecretSHA256 string   `json:"secretSHA256,omitempty"`
	RedirectURIs []string `json:"redirectURIs"`
	// Groups begränsar vilka användare som får logga in i appen. Tom lista
	// betyder alla.
	Groups []string `json:"groups,omitempty"`
	// GitLab gör att appen kan logga in som mot GitLab (OAuth 2 utan
	// openid, användaren från /api/v4/user). Mattermost Team Edition kan
	// bara logga in så.
	GitLab bool `json:"gitlab,omitempty"`
}

// HashSecret ger värdet för Client.SecretSHA256.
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
		errs = append(errs, fmt.Errorf("issuer %q ska vara en https-adress utan avslutande snedstreck", c.Issuer))
	}
	seen := map[string]bool{}
	for _, cl := range c.Clients {
		if cl.ID == "" || seen[cl.ID] {
			errs = append(errs, fmt.Errorf("klient-id %q saknas eller finns två gånger", cl.ID))
		}
		seen[cl.ID] = true
		if len(cl.RedirectURIs) == 0 {
			errs = append(errs, fmt.Errorf("klienten %s saknar redirectURIs", cl.ID))
		}
		for _, r := range cl.RedirectURIs {
			if ru, err := url.Parse(r); err != nil || ru.Scheme == "" || ru.Host == "" || ru.Fragment != "" {
				errs = append(errs, fmt.Errorf("klienten %s har ogiltig redirect-adress %q", cl.ID, r))
			}
		}
	}
	seenSP := map[string]bool{}
	for _, sp := range c.SAML {
		if sp.EntityID == "" || seenSP[sp.EntityID] {
			errs = append(errs, fmt.Errorf("SAML-appens entityID %q saknas eller finns två gånger", sp.EntityID))
		}
		seenSP[sp.EntityID] = true
		if len(sp.ACSURLs) == 0 {
			errs = append(errs, fmt.Errorf("SAML-appen %s saknar acsURLs", sp.EntityID))
		}
		for _, a := range sp.ACSURLs {
			if u, err := url.Parse(a); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				errs = append(errs, fmt.Errorf("SAML-appen %s har ogiltig acs-adress %q", sp.EntityID, a))
			}
		}
		if sp.NameID != "" && sp.NameID != "uid" && sp.NameID != "email" {
			errs = append(errs, fmt.Errorf("SAML-appen %s: nameID måste vara uid eller email", sp.EntityID))
		}
	}
	return errors.Join(errs...)
}
