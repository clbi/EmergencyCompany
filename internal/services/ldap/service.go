package ldap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's configuration. The certificates are in /etc/ec as
// tls.crt, tls.key (the server's) and ca.crt (the conductor's CA).
type Config struct {
	Domain string `json:"domain"`
	// Listen is LDAP without TLS, default ":389". "-" turns it off. Several
	// addresses are separated by commas, for example when Samba AD has 389 on its
	// own address on the same host.
	Listen string `json:"listen,omitempty"`
	// ListenTLS is LDAPS, default ":636", and can also have several addresses.
	ListenTLS string `json:"listenTLS,omitempty"`
	// AdminListen is the admin API, default ":7389".
	AdminListen    string `json:"adminListen,omitempty"`
	AllowAnonymous bool   `json:"allowAnonymous,omitempty"`
	// ServiceAccounts may bind and read the whole directory, for example
	// the identity service. The passwords are given as argon2id hashes (HashPassword).
	ServiceAccounts []ServiceAccount `json:"serviceAccounts,omitempty"`
	// SyncClients are the names of client certificates (from the conductor's CA) that
	// may fetch NT hashes and new passwords via /v1/sync, for example
	// Samba AD (see ADR 0008).
	SyncClients []string `json:"syncClients,omitempty"`
}

// ServiceAccount is a service account, cn=<Name>,ou=services,<base>.
type ServiceAccount struct {
	Name         string `json:"name"`
	PasswordHash string `json:"passwordHash"`
	// SignInOnly shows the account only what a computer needs to sign people in
	// (ADR 0049): not mail addresses, phone numbers and titles. Its password is on
	// every Ubuntu computer.
	SignInOnly bool `json:"signInOnly,omitempty"`
}

// Service is the LDAP service.
var Service = svc.Service{
	Name:        "ldap",
	Description: "directory with the company's users and groups",
	Run:         run,
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if cfg.Domain == "" {
		return errors.New("domain is missing")
	}
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	def(&cfg.Listen, ":389")
	def(&cfg.ListenTLS, ":636")
	def(&cfg.AdminListen, ":7389")

	dir, err := OpenDirectory(filepath.Join(env.DataDir, "directory.json"))
	if err != nil {
		return err
	}
	dir.SyncClients = cfg.SyncClients
	cert, err := tls.X509KeyPair(must(env.File("tls.crt")), must(env.File("tls.key")))
	if err != nil {
		return fmt.Errorf("read certificates: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(must(env.File("ca.crt"))) {
		return errors.New("ca.crt is missing or invalid")
	}

	ls := NewLDAPServer(dir, cfg.Domain, cfg.AllowAnonymous, env.Log)
	ls.Services = map[string]ServiceAccount{}
	for _, a := range cfg.ServiceAccounts {
		ls.Services[strings.ToLower(a.Name)] = a
	}
	srv := ls.Server()
	defer srv.Close()

	var listeners []string
	if cfg.Listen != "-" {
		listeners = strings.Split(cfg.Listen, ",")
	}
	ldapsTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	tlsListeners := strings.Split(cfg.ListenTLS, ",")
	errc := make(chan error, len(listeners)+len(tlsListeners)+1)
	for i, addr := range append(listeners, tlsListeners...) {
		l, err := net.Listen("tcp", strings.TrimSpace(addr))
		if err != nil {
			return err
		}
		if i >= len(listeners) {
			l = tls.NewListener(l, ldapsTLS)
		}
		go func() { errc <- srv.Serve(l) }()
	}

	admin := &http.Server{
		Addr:              cfg.AdminListen,
		Handler:           AdminHandler(dir, env.Log),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientCAs:    pool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			MinVersion:   tls.VersionTLS13,
		},
	}
	go func() { errc <- admin.ListenAndServeTLS("", "") }()
	defer func() { _ = admin.Close() }()

	env.Log.Info("listening", "ldap", cfg.Listen, "ldaps", cfg.ListenTLS, "admin", cfg.AdminListen, "base", BaseDN(cfg.Domain))
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-errc:
	}
	return err
}

func must(b []byte, err error) []byte {
	if err != nil {
		return nil
	}
	return b
}
