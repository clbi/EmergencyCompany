package idp

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// Identity är en inloggad användare.
type Identity struct {
	UID       string   `json:"uid"`
	Name      string   `json:"name"`
	GivenName string   `json:"givenName"`
	Surname   string   `json:"surname"`
	Mail      string   `json:"mail,omitempty"`
	Groups    []string `json:"groups"`
}

// ErrBadCredentials betyder fel användarnamn eller lösenord.
var ErrBadCredentials = errors.New("fel användarnamn eller lösenord")

// ErrNoUser betyder att användaren inte finns eller är avstängd.
var ErrNoUser = errors.New("användaren finns inte eller är avstängd")

// Directory slår upp och autentiserar användare.
type Directory interface {
	// Authenticate kontrollerar lösenordet och returnerar användaren.
	Authenticate(uid, password string) (Identity, error)
	// Lookup hämtar en användare utan lösenord, efter inloggning med passkey.
	Lookup(uid string) (Identity, error)
}

// LDAPDirectory autentiserar mot katalogen med en LDAP-bind som användaren
// och läser sedan användarens egen post. Uppslag utan lösenord görs med ett
// tjänstekonto (BindDN).
type LDAPDirectory struct {
	URL          string // ldap:// eller ldaps://
	BaseDN       string
	TLS          *tls.Config
	BindDN       string
	BindPassword string
}

var userAttrs = []string{"uid", "cn", "givenName", "sn", "mail", "memberOf", "nsAccountLock"}

// Lookup implementerar Directory.
func (d *LDAPDirectory) Lookup(uid string) (Identity, error) {
	uid = strings.ToLower(strings.TrimSpace(uid))
	if d.BindDN == "" {
		return Identity{}, errors.New("inget tjänstekonto för katalogen är inställt")
	}
	conn, err := d.dial()
	if err != nil {
		return Identity{}, fmt.Errorf("kan inte nå katalogen: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.Bind(d.BindDN, d.BindPassword); err != nil {
		return Identity{}, fmt.Errorf("katalogen: tjänstekontot: %w", err)
	}
	res, err := conn.Search(goldap.NewSearchRequest("ou=people,"+d.BaseDN, goldap.ScopeSingleLevel, goldap.NeverDerefAliases, 2, 10, false,
		"(uid="+goldap.EscapeFilter(uid)+")", userAttrs, nil))
	if err != nil {
		return Identity{}, fmt.Errorf("katalogen: %w", err)
	}
	if len(res.Entries) != 1 || strings.EqualFold(res.Entries[0].GetAttributeValue("nsAccountLock"), "true") {
		return Identity{}, ErrNoUser
	}
	return identityOf(res.Entries[0]), nil
}

func identityOf(e *goldap.Entry) Identity {
	id := Identity{
		UID:       e.GetAttributeValue("uid"),
		Name:      e.GetAttributeValue("cn"),
		GivenName: e.GetAttributeValue("givenName"),
		Surname:   e.GetAttributeValue("sn"),
		Mail:      e.GetAttributeValue("mail"),
		Groups:    []string{},
	}
	for _, g := range e.GetAttributeValues("memberOf") {
		if p, err := goldap.ParseDN(g); err == nil && len(p.RDNs) > 0 && len(p.RDNs[0].Attributes) > 0 {
			id.Groups = append(id.Groups, p.RDNs[0].Attributes[0].Value)
		}
	}
	return id
}

func (d *LDAPDirectory) dial() (*goldap.Conn, error) {
	u, err := url.Parse(d.URL)
	if err != nil {
		return nil, err
	}
	host := u.Host
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	switch u.Scheme {
	case "ldaps":
		if u.Port() == "" {
			host = net.JoinHostPort(u.Hostname(), "636")
		}
		cfg := d.TLS.Clone()
		if cfg == nil {
			cfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = u.Hostname()
		}
		return goldap.DialURL("ldaps://"+host, goldap.DialWithDialer(dialer), goldap.DialWithTLSConfig(cfg))
	case "ldap":
		if u.Port() == "" {
			host = net.JoinHostPort(u.Hostname(), "389")
		}
		return goldap.DialURL("ldap://"+host, goldap.DialWithDialer(dialer))
	}
	return nil, fmt.Errorf("okänt schema i %q", d.URL)
}

// Authenticate implementerar Directory.
func (d *LDAPDirectory) Authenticate(uid, password string) (Identity, error) {
	uid = strings.ToLower(strings.TrimSpace(uid))
	if at := strings.IndexByte(uid, '@'); at > 0 {
		uid = uid[:at] // anna.svensson@exempel.se fungerar också
	}
	if uid == "" || password == "" || strings.ContainsAny(uid, ",=+<>#;\\\"") {
		return Identity{}, ErrBadCredentials
	}
	conn, err := d.dial()
	if err != nil {
		return Identity{}, fmt.Errorf("kan inte nå katalogen: %w", err)
	}
	defer func() { _ = conn.Close() }()
	dn := "uid=" + uid + ",ou=people," + d.BaseDN
	if err := conn.Bind(dn, password); err != nil {
		if goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials) {
			return Identity{}, ErrBadCredentials
		}
		return Identity{}, fmt.Errorf("katalogen: %w", err)
	}
	res, err := conn.Search(goldap.NewSearchRequest(dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 1, 10, false,
		"(objectClass=*)", userAttrs, nil))
	if err != nil || len(res.Entries) != 1 {
		return Identity{}, fmt.Errorf("katalogen: kan inte läsa %s: %v", dn, err)
	}
	return identityOf(res.Entries[0]), nil
}
