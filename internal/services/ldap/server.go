// Package ldap is the company directory: users and groups that
// applications read via LDAP and that the conductor changes via an admin API
// over mutual TLS.
package ldap

import (
	"log/slog"
	"strings"
	"sync"

	"github.com/hashicorp/go-hclog"
	"github.com/jimlambrt/gldap"
)

// LDAPServer answers LDAP requests against the directory.
type LDAPServer struct {
	dir            *Directory
	domain         string
	base           string
	allowAnonymous bool
	log            *slog.Logger
	// Services are service accounts (name -> argon2id hash) that other services,
	// for example the identity service, bind with to look up users.
	// DN is cn=<name>,ou=services,<base>.
	Services map[string]string

	mu    sync.Mutex
	bound map[int]string // connection -> signed-in user's DN
}

// NewLDAPServer creates a server for the domain.
func NewLDAPServer(dir *Directory, domain string, allowAnonymous bool, log *slog.Logger) *LDAPServer {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &LDAPServer{dir: dir, domain: domain, base: BaseDN(domain), allowAnonymous: allowAnonymous, log: log, bound: map[int]string{}}
}

// Server builds a gldap server. LDAPS is had by starting it with
// Run(addr, gldap.WithTLSConfig(...)).
func (s *LDAPServer) Server() (*gldap.Server, error) {
	opts := []gldap.Option{
		gldap.WithLogger(hclog.New(&hclog.LoggerOptions{Level: hclog.Off})),
		gldap.WithOnClose(func(id int) {
			s.mu.Lock()
			delete(s.bound, id)
			s.mu.Unlock()
		}),
	}
	srv, err := gldap.NewServer(opts...)
	if err != nil {
		return nil, err
	}
	mux, err := gldap.NewMux()
	if err != nil {
		return nil, err
	}
	if err := mux.Bind(s.bind); err != nil {
		return nil, err
	}
	if err := mux.Search(s.search); err != nil {
		return nil, err
	}
	if err := mux.Unbind(func(_ *gldap.ResponseWriter, r *gldap.Request) {
		s.mu.Lock()
		delete(s.bound, r.ConnectionID())
		s.mu.Unlock()
	}); err != nil {
		return nil, err
	}
	// Who am I (RFC 4532), which for example ldapwhoami uses. gldap cannot
	// send authzId, so the answer is just "succeeded".
	if err := mux.ExtendedOperation(func(w *gldap.ResponseWriter, r *gldap.Request) {
		resp := r.NewExtendedResponse(gldap.WithResponseCode(gldap.ResultSuccess))
		resp.SetResponseName(gldap.ExtendedOperationWhoAmI)
		_ = w.Write(resp)
	}, gldap.ExtendedOperationWhoAmI); err != nil {
		return nil, err
	}
	if err := mux.DefaultRoute(func(w *gldap.ResponseWriter, r *gldap.Request) {
		_ = w.Write(r.NewResponse(gldap.WithResponseCode(gldap.ResultUnwillingToPerform),
			gldap.WithDiagnosticMessage("the directory is changed via the conductor")))
	}); err != nil {
		return nil, err
	}
	if err := srv.Router(mux); err != nil {
		return nil, err
	}
	return srv, nil
}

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

func (s *LDAPServer) bind(w *gldap.ResponseWriter, r *gldap.Request) {
	resp := r.NewBindResponse(gldap.WithResponseCode(gldap.ResultInvalidCredentials))
	defer func() { _ = w.Write(resp) }()
	m, err := r.GetSimpleBindMessage()
	if err != nil {
		resp.SetResultCode(gldap.ResultAuthMethodNotSupported)
		return
	}
	s.mu.Lock()
	delete(s.bound, r.ConnectionID())
	s.mu.Unlock()
	if m.UserName == "" && m.Password == "" {
		resp.SetResultCode(gldap.ResultSuccess) // anonym
		return
	}
	if name, ok := s.serviceFromBindName(m.UserName); ok {
		hash, known := s.Services[name]
		if ok, _ := VerifyPassword(hash, string(m.Password)); !known || !ok {
			s.log.Warn("failed sign-in for service account", "name", m.UserName)
			return
		}
		s.mu.Lock()
		s.bound[r.ConnectionID()] = ServiceDN(s.base, name)
		s.mu.Unlock()
		resp.SetResultCode(gldap.ResultSuccess)
		return
	}
	uid, ok := s.uidFromBindName(m.UserName)
	if !ok || m.Password == "" || !s.dir.Authenticate(uid, string(m.Password)) {
		s.log.Warn("failed sign-in", "name", m.UserName)
		return
	}
	s.mu.Lock()
	s.bound[r.ConnectionID()] = UserDN(s.base, uid)
	s.mu.Unlock()
	resp.SetResultCode(gldap.ResultSuccess)
}

func (s *LDAPServer) search(w *gldap.ResponseWriter, r *gldap.Request) {
	resp := r.NewSearchDoneResponse(gldap.WithResponseCode(gldap.ResultSuccess))
	defer func() { _ = w.Write(resp) }()
	m, err := r.GetSearchMessage()
	if err != nil {
		resp.SetResultCode(gldap.ResultProtocolError)
		return
	}
	// Root DSE is always readable, so that clients can find the namespace.
	if m.BaseDN == "" && m.Scope == gldap.BaseObject {
		e := r.NewSearchResponseEntry("", gldap.WithAttributes(map[string][]string{
			"objectClass":          {"top"},
			"namingContexts":       {s.base},
			"supportedLDAPVersion": {"3"},
			"vendorName":           {"EmergencyCompany"},
		}))
		_ = w.Write(e)
		return
	}
	s.mu.Lock()
	_, authed := s.bound[r.ConnectionID()]
	s.mu.Unlock()
	if !authed && !s.allowAnonymous {
		resp.SetResultCode(gldap.ResultInsufficientAccessRights)
		return
	}
	f, err := CompileFilter(m.Filter)
	if err != nil {
		resp.SetResultCode(gldap.ResultFilterError)
		return
	}
	base := NormalizeDN(m.BaseDN)
	if base != "" && !InScope(base, s.base, 2) {
		resp.SetResultCode(gldap.ResultNoSuchObject)
		return
	}
	want := map[string]bool{}
	all := len(m.Attributes) == 0
	for _, a := range m.Attributes {
		if a == "*" {
			all = true
		}
		want[strings.ToLower(a)] = true
	}
	n := int64(0)
	found := false
	for _, e := range s.dir.Entries(s.base, s.domain) {
		if NormalizeDN(e.DN) == base {
			found = true
		}
		if !InScope(e.DN, base, int(m.Scope)) || !f.Match(e.Attrs) {
			continue
		}
		// The limit is exceeded only when there are more hits than it.
		if m.SizeLimit > 0 && n >= m.SizeLimit {
			resp.SetResultCode(gldap.ResultSizeLimitExceeded)
			return
		}
		attrs := map[string][]string{}
		for k, v := range e.Attrs {
			if all || want[k] {
				if m.TypesOnly {
					v = nil
				}
				attrs[canonical(k)] = v
			}
		}
		_ = w.Write(r.NewSearchResponseEntry(e.DN, gldap.WithAttributes(attrs)))
		n++
	}
	if base != "" && !found {
		resp.SetResultCode(gldap.ResultNoSuchObject)
	}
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
