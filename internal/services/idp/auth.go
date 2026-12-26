package idp

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// Identity is a signed-in user.
type Identity struct {
	UID string `json:"uid"`
	// Number is the account's uidNumber. The directory never uses a number
	// again, so it tells a new person from an earlier one with the same username.
	Number    int      `json:"number"`
	Name      string   `json:"name"`
	GivenName string   `json:"givenName"`
	Surname   string   `json:"surname"`
	Mail      string   `json:"mail,omitempty"`
	Groups    []string `json:"groups"`
}

// ErrBadCredentials means a wrong username or password.
var ErrBadCredentials = errors.New("wrong username or password")

// ErrNoUser means the user does not exist or is disabled.
var ErrNoUser = errors.New("the user does not exist or is disabled")

// Directory looks up and authenticates users.
type Directory interface {
	// Authenticate checks the password and returns the user.
	Authenticate(uid, password string) (Identity, error)
	// Lookup fetches a user without a password, after sign-in with a passkey.
	Lookup(uid string) (Identity, error)
}

// LDAPDirectory authenticates against the directory with an LDAP bind as the
// user and then reads the user's own entry. Lookups without a password use a
// service account (BindDN).
type LDAPDirectory struct {
	URL          string // ldap:// or ldaps://
	BaseDN       string
	TLS          *tls.Config
	BindDN       string
	BindPassword string
}

var userAttrs = []string{"uid", "uidNumber", "cn", "givenName", "sn", "mail", "memberOf", "nsAccountLock"}

// Lookup implementerar Directory.
func (d *LDAPDirectory) Lookup(uid string) (Identity, error) {
	uid = strings.ToLower(strings.TrimSpace(uid))
	if d.BindDN == "" {
		return Identity{}, errors.New("no service account for the directory is set")
	}
	conn, err := d.dial()
	if err != nil {
		return Identity{}, fmt.Errorf("cannot reach the directory: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.Bind(d.BindDN, d.BindPassword); err != nil {
		return Identity{}, fmt.Errorf("the directory: the service account: %w", err)
	}
	res, err := conn.Search(goldap.NewSearchRequest("ou=people,"+d.BaseDN, goldap.ScopeSingleLevel, goldap.NeverDerefAliases, 2, 10, false,
		"(uid="+goldap.EscapeFilter(uid)+")", userAttrs, nil))
	if err != nil {
		return Identity{}, fmt.Errorf("the directory: %w", err)
	}
	if len(res.Entries) != 1 || strings.EqualFold(res.Entries[0].GetAttributeValue("nsAccountLock"), "true") {
		return Identity{}, ErrNoUser
	}
	return identityOf(res.Entries[0])
}

func identityOf(e *goldap.Entry) (Identity, error) {
	number, err := strconv.Atoi(e.GetAttributeValue("uidNumber"))
	if err != nil || number <= 0 {
		return Identity{}, fmt.Errorf("the directory: %s has no uidNumber", e.DN)
	}
	id := Identity{
		Number:    number,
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
	return id, nil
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
	return nil, fmt.Errorf("unknown scheme in %q", d.URL)
}

// usernameRE is the usernames the directory allows (internal/services/ldap).
var usernameRE = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)

// username is the account someone means with what they typed as username, so
// that all spellings of it are the same account. It is false if there can be no
// such account.
func username(typed string) (string, bool) {
	uid, _, _ := strings.Cut(strings.ToLower(typed), "@") // anna.svensson@exempel.se works too
	uid = strings.TrimSpace(uid)
	return uid, usernameRE.MatchString(uid)
}

// Authenticate implementerar Directory.
func (d *LDAPDirectory) Authenticate(uid, password string) (Identity, error) {
	uid, ok := username(uid)
	if !ok || password == "" {
		return Identity{}, ErrBadCredentials
	}
	conn, err := d.dial()
	if err != nil {
		return Identity{}, fmt.Errorf("cannot reach the directory: %w", err)
	}
	defer func() { _ = conn.Close() }()
	dn := "uid=" + uid + ",ou=people," + d.BaseDN
	if err := conn.Bind(dn, password); err != nil {
		if goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials) {
			return Identity{}, ErrBadCredentials
		}
		return Identity{}, fmt.Errorf("the directory: %w", err)
	}
	res, err := conn.Search(goldap.NewSearchRequest(dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 1, 10, false,
		"(objectClass=*)", userAttrs, nil))
	if err != nil || len(res.Entries) != 1 {
		return Identity{}, fmt.Errorf("the directory: cannot read %s: %v", dn, err)
	}
	return identityOf(res.Entries[0])
}
