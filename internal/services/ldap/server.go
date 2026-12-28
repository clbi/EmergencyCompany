// Package ldap is the company directory: users and groups that
// applications read via LDAP and that the conductor changes via an admin API
// over mutual TLS.
package ldap

import (
	"log/slog"
	"maps"
	"strings"

	"github.com/clbi/emergencycompany/internal/ldapserver"
)

// LDAPServer answers LDAP requests against the directory.
type LDAPServer struct {
	dir            *Directory
	domain         string
	base           string
	allowAnonymous bool
	log            *slog.Logger
	// Services are service accounts by name that other services, for example the
	// identity service, bind with to look up users.
	// DN is cn=<name>,ou=services,<base>.
	Services map[string]ServiceAccount
}

// signInAttrs is what an account with SignInOnly sees.
var signInAttrs = map[string]bool{"objectclass": true, "uid": true, "cn": true, "uidnumber": true, "gidnumber": true,
	"homedirectory": true, "loginshell": true, "memberuid": true, "nsaccountlock": true, "ou": true, "dc": true}

// NewLDAPServer creates a server for the domain.
func NewLDAPServer(dir *Directory, domain string, allowAnonymous bool, log *slog.Logger) *LDAPServer {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &LDAPServer{dir: dir, domain: domain, base: BaseDN(domain), allowAnonymous: allowAnonymous, log: log}
}

// Server is the server to listen with. LDAPS is had by giving its Serve a
// listener from tls.NewListener.
func (s *LDAPServer) Server() *ldapserver.Server { return ldapserver.New(s, s.log) }

// ServiceDN is a service account's DN.
func ServiceDN(base, name string) string { return "cn=" + name + ",ou=services," + base }

func (s *LDAPServer) serviceFromBindName(name string) (string, bool) {
	n := NormalizeDN(name)
	suffix := ",ou=services," + NormalizeDN(s.base)
	if !strings.HasPrefix(n, "cn=") || !strings.HasSuffix(n, suffix) {
		return "", false
	}
	return strings.TrimSuffix(strings.TrimPrefix(n, "cn="), suffix), true
}

// uidFromBindName interprets "uid=alice,ou=people,dc=…", "alice" and
// "alice@exempel.se".
func (s *LDAPServer) uidFromBindName(name string) (string, bool) {
	n := NormalizeDN(name)
	if strings.Contains(n, "=") {
		suffix := "," + NormalizeDN(peopleDN(s.base))
		if !strings.HasPrefix(n, "uid=") || !strings.HasSuffix(n, suffix) {
			return "", false
		}
		return strings.TrimSuffix(strings.TrimPrefix(n, "uid="), suffix), true
	}
	if local, dom, ok := strings.Cut(n, "@"); ok {
		if dom != strings.ToLower(s.domain) {
			return "", false
		}
		return local, true
	}
	return n, n != ""
}

// Bind checks the password of a service account or a user.
func (s *LDAPServer) Bind(name, password string) (string, bool) {
	if service, ok := s.serviceFromBindName(name); ok {
		account, known := s.Services[service]
		if ok, _ := VerifyPassword(account.PasswordHash, password); !known || !ok {
			s.log.Warn("failed sign-in for service account", "name", shorten(name))
			return "", false
		}
		return ServiceDN(s.base, service), true
	}
	uid, ok := s.uidFromBindName(name)
	if !ok || !s.dir.Authenticate(uid, password) {
		s.log.Warn("failed sign-in", "name", shorten(name))
		return "", false
	}
	return UserDN(s.base, uid), true
}

// shorten limits what a stranger can write in the log.
func shorten(name string) string {
	if len(name) > 200 {
		return strings.ToValidUTF8(name[:200], "") + "…"
	}
	return name
}

// Search finds the entries that the client may see and asks for.
func (s *LDAPServer) Search(boundDN string, r *ldapserver.SearchRequest, send func(ldapserver.Entry) error) ldapserver.Code {
	// Root DSE is always readable, so that clients can find the namespace.
	if r.BaseDN == "" && r.Scope == ldapserver.BaseObject {
		_ = send(ldapserver.Entry{Attrs: map[string][]string{
			"objectClass":          {"top"},
			"namingContexts":       {s.base},
			"supportedLDAPVersion": {"3"},
			"vendorName":           {"EmergencyCompany"},
		}})
		return ldapserver.Success
	}
	if boundDN == "" && !s.allowAnonymous {
		return ldapserver.InsufficientAccessRights
	}
	base := NormalizeDN(r.BaseDN)
	if base != "" && !InScope(base, s.base, 2) {
		return ldapserver.NoSuchObject
	}
	want := map[string]bool{}
	all := len(r.Attributes) == 0
	for _, a := range r.Attributes {
		if a == "*" {
			all = true
		}
		want[strings.ToLower(a)] = true
	}
	service, _ := s.serviceFromBindName(boundDN)
	signInOnly := s.Services[service].SignInOnly
	n := 0
	found := false
	for _, e := range s.dir.Entries(s.base, s.domain) {
		if NormalizeDN(e.DN) == base {
			found = true
		}
		// Before the filter, which would otherwise tell what the rest is.
		if signInOnly {
			maps.DeleteFunc(e.Attrs, func(k string, _ []string) bool { return !signInAttrs[k] })
			// On the computers everyone has a group of their own with their own
			// number. The number of the group everyone shares is also the first
			// user's, so that person's group would have had everyone in it.
			if uid, ok := e.Attrs["uidnumber"]; ok {
				e.Attrs["gidnumber"] = uid
			}
		}
		if !InScope(e.DN, base, int(r.Scope)) || !r.Filter.Match(e.Attrs) {
			continue
		}
		// The limit is exceeded only when there are more hits than it.
		if r.SizeLimit > 0 && n >= r.SizeLimit {
			return ldapserver.SizeLimitExceeded
		}
		attrs := map[string][]string{}
		for k, v := range e.Attrs {
			if all || want[k] {
				attrs[canonical(k)] = v
			}
		}
		if err := send(ldapserver.Entry{DN: e.DN, Attrs: attrs}); err != nil {
			return ldapserver.Unavailable
		}
		n++
	}
	if base != "" && !found {
		return ldapserver.NoSuchObject
	}
	return ldapserver.Success
}

// canonicalNames gives the attribute names the spelling the schema uses, so
// that clients that compare case-sensitively find them.
var canonicalNames = map[string]string{}

func init() {
	for _, n := range []string{"objectClass", "uid", "cn", "sn", "givenName", "displayName", "mail", "telephoneNumber", "title",
		"uidNumber", "gidNumber", "homeDirectory", "loginShell", "memberOf", "member", "memberUid",
		"nsAccountLock", "description", "ou", "dc", AttrMailbox, AttrMailAlias} {
		canonicalNames[strings.ToLower(n)] = n
	}
}

func canonical(name string) string {
	if c, ok := canonicalNames[name]; ok {
		return c
	}
	return name
}
