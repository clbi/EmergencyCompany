// Package ldap är företagets katalog: användare och grupper som
// applikationer läser via LDAP och som dirigenten ändrar via ett admin-API
// över ömsesidig TLS.
package ldap

import (
	"log/slog"
	"strings"
	"sync"

	"github.com/hashicorp/go-hclog"
	"github.com/jimlambrt/gldap"
)

// LDAPServer besvarar LDAP-förfrågningar mot katalogen.
type LDAPServer struct {
	dir            *Directory
	domain         string
	base           string
	allowAnonymous bool
	log            *slog.Logger
	// Services är tjänstekonton (namn -> argon2id-hash) som andra tjänster,
	// till exempel identitetstjänsten, binder med för att slå upp användare.
	// DN är cn=<namn>,ou=services,<bas>.
	Services map[string]string

	mu    sync.Mutex
	bound map[int]string // anslutning -> inloggad användares DN
}

// NewLDAPServer skapar en server för domänen.
func NewLDAPServer(dir *Directory, domain string, allowAnonymous bool, log *slog.Logger) *LDAPServer {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &LDAPServer{dir: dir, domain: domain, base: BaseDN(domain), allowAnonymous: allowAnonymous, log: log, bound: map[int]string{}}
}

// Server bygger en gldap-server. LDAPS fås genom att starta den med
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
	// Who am I (RFC 4532), som till exempel ldapwhoami använder. gldap kan
	// inte skicka med authzId, så svaret är bara "lyckades".
	if err := mux.ExtendedOperation(func(w *gldap.ResponseWriter, r *gldap.Request) {
		resp := r.NewExtendedResponse(gldap.WithResponseCode(gldap.ResultSuccess))
		resp.SetResponseName(gldap.ExtendedOperationWhoAmI)
		_ = w.Write(resp)
	}, gldap.ExtendedOperationWhoAmI); err != nil {
		return nil, err
	}
	if err := mux.DefaultRoute(func(w *gldap.ResponseWriter, r *gldap.Request) {
		_ = w.Write(r.NewResponse(gldap.WithResponseCode(gldap.ResultUnwillingToPerform),
			gldap.WithDiagnosticMessage("katalogen ändras via dirigenten")))
	}); err != nil {
		return nil, err
	}
	if err := srv.Router(mux); err != nil {
		return nil, err
	}
	return srv, nil
}

// ServiceDN är ett tjänstekontos DN.
func ServiceDN(base, name string) string { return "cn=" + name + ",ou=services," + base }

func (s *LDAPServer) serviceFromBindName(name string) (string, bool) {
	n := NormalizeDN(name)
	suffix := ",ou=services," + NormalizeDN(s.base)
	if !strings.HasPrefix(n, "cn=") || !strings.HasSuffix(n, suffix) {
		return "", false
	}
	return strings.TrimSuffix(strings.TrimPrefix(n, "cn="), suffix), true
}

// uidFromBindName tolkar "uid=alice,ou=people,dc=…", "alice" och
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
			s.log.Warn("misslyckad inloggning för tjänstekonto", "namn", m.UserName)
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
		s.log.Warn("misslyckad inloggning", "namn", m.UserName)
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
	// Root DSE är alltid läsbar, så att klienter kan hitta namnrymden.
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
		// Gränsen är överskriden först när det finns fler träffar än den.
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

// canonicalNames ger attributnamnen den skrivning som schemat använder, så
// att klienter som jämför skiftlägeskänsligt hittar dem.
var canonicalNames = map[string]string{}

func init() {
	for _, n := range []string{"objectClass", "uid", "cn", "sn", "givenName", "displayName", "mail",
		"uidNumber", "gidNumber", "homeDirectory", "loginShell", "memberOf", "member", "memberUid",
		"nsAccountLock", "description", "ou", "dc"} {
		canonicalNames[strings.ToLower(n)] = n
	}
}

func canonical(name string) string {
	if c, ok := canonicalNames[name]; ok {
		return c
	}
	return name
}
