package chat

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// Person is someone in the directory.
type Person struct {
	UID   string `json:"uid"`
	Name  string `json:"name"`
	Title string `json:"title,omitempty"`
	Admin bool   `json:"admin,omitempty"`
	// Active is false for someone who is disabled or deleted. They stay as the
	// authors of what they have written.
	Active bool `json:"active"`
	// Number is the account's uidNumber, which tells a new person from an
	// earlier one with the same user name.
	Number int `json:"-"`
}

// Group is a group in the directory with its members' user names.
type Group struct {
	Name    string
	Members []string
}

// directory gives everyone in the directory, also the disabled, and the groups.
type directory interface {
	Read() ([]Person, []Group, error)
}

// LDAPConfig is how the chat reads the directory, with a service account.
type LDAPConfig struct {
	URL          string `json:"url"` // ldaps://
	BaseDN       string `json:"baseDN"`
	BindDN       string `json:"bindDN"`
	BindPassword string `json:"bindPassword"`
}

type ldapDirectory struct {
	cfg        LDAPConfig
	adminGroup string
	tls        *tls.Config
}

func (d *ldapDirectory) Read() ([]Person, []Group, error) {
	conn, err := goldap.DialURL(d.cfg.URL, goldap.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}), goldap.DialWithTLSConfig(d.tls))
	if err != nil {
		return nil, nil, fmt.Errorf("cannot reach the directory: %w", err)
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(10 * time.Second)
	if err := conn.Bind(d.cfg.BindDN, d.cfg.BindPassword); err != nil {
		return nil, nil, fmt.Errorf("the directory: the service account: %w", err)
	}
	search := func(ou, filter string, attrs ...string) ([]*goldap.Entry, error) {
		res, err := conn.Search(goldap.NewSearchRequest("ou="+ou+","+d.cfg.BaseDN, goldap.ScopeSingleLevel, goldap.NeverDerefAliases, 0, 10, false, filter, attrs, nil))
		if err != nil {
			return nil, fmt.Errorf("the directory: %w", err)
		}
		return res.Entries, nil
	}
	es, err := search("groups", "(objectClass=posixGroup)", "cn", "memberUid")
	if err != nil {
		return nil, nil, err
	}
	var admins []string
	groups := make([]Group, 0, len(es))
	for _, e := range es {
		g := Group{Name: e.GetAttributeValue("cn"), Members: e.GetAttributeValues("memberUid")}
		groups = append(groups, g)
		if d.adminGroup != "" && strings.EqualFold(g.Name, d.adminGroup) {
			admins = g.Members
		}
	}
	if es, err = search("people", "(objectClass=person)", "uid", "uidNumber", "cn", "title", "nsAccountLock"); err != nil {
		return nil, nil, err
	}
	// The directory always has at least one administrator. An empty list is a
	// fault, and would sign everyone out.
	if len(es) == 0 {
		return nil, nil, errors.New("the directory is empty")
	}
	people := make([]Person, 0, len(es))
	for _, e := range es {
		p := Person{UID: e.GetAttributeValue("uid"), Name: e.GetAttributeValue("cn"), Title: e.GetAttributeValue("title"),
			Active: !strings.EqualFold(e.GetAttributeValue("nsAccountLock"), "true")}
		p.Number, _ = strconv.Atoi(e.GetAttributeValue("uidNumber"))
		p.Admin = slices.Contains(admins, p.UID)
		people = append(people, p)
	}
	return people, groups, nil
}
