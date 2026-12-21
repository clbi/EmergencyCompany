package intranet

import (
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// Contact is a person in the contact list.
type Contact struct {
	UID   string `json:"uid"`
	Name  string `json:"name"`
	Title string `json:"title,omitempty"`
	Phone string `json:"phone,omitempty"`
	Mail  string `json:"mail,omitempty"`
}

// directory gives the people in the contact list.
type directory interface {
	Contacts() ([]Contact, error)
}

// LDAPConfig is how the intranet reads the directory, with a service account.
type LDAPConfig struct {
	URL          string `json:"url"` // ldaps://
	BaseDN       string `json:"baseDN"`
	BindDN       string `json:"bindDN"`
	BindPassword string `json:"bindPassword"`
}

type ldapDirectory struct {
	cfg LDAPConfig
	tls *tls.Config
}

// Contacts lists everyone in the directory who is not disabled, by name.
func (d *ldapDirectory) Contacts() ([]Contact, error) {
	conn, err := goldap.DialURL(d.cfg.URL, goldap.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}), goldap.DialWithTLSConfig(d.tls))
	if err != nil {
		return nil, fmt.Errorf("cannot reach the directory: %w", err)
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(10 * time.Second)
	if err := conn.Bind(d.cfg.BindDN, d.cfg.BindPassword); err != nil {
		return nil, fmt.Errorf("the directory: the service account: %w", err)
	}
	res, err := conn.Search(goldap.NewSearchRequest("ou=people,"+d.cfg.BaseDN, goldap.ScopeSingleLevel, goldap.NeverDerefAliases, 0, 10, false,
		"(objectClass=person)", []string{"uid", "cn", "title", "telephoneNumber", "mail", "nsAccountLock"}, nil))
	if err != nil {
		return nil, fmt.Errorf("the directory: %w", err)
	}
	out := []Contact{}
	for _, e := range res.Entries {
		if strings.EqualFold(e.GetAttributeValue("nsAccountLock"), "true") {
			continue
		}
		out = append(out, Contact{UID: e.GetAttributeValue("uid"), Name: e.GetAttributeValue("cn"), Title: e.GetAttributeValue("title"),
			Phone: e.GetAttributeValue("telephoneNumber"), Mail: e.GetAttributeValue("mail")})
	}
	slices.SortFunc(out, func(a, b Contact) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out, nil
}
