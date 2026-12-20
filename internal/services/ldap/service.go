package ldap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/jimlambrt/gldap"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config är tjänstens konfiguration. Certifikaten ligger i /etc/ec som
// tls.crt, tls.key (serverns) och ca.crt (dirigentens CA).
type Config struct {
	Domain string `json:"domain"`
	// Listen är LDAP utan TLS, standard ":389". Tom sträng "-" stänger av.
	Listen string `json:"listen,omitempty"`
	// ListenTLS är LDAPS, standard ":636".
	ListenTLS string `json:"listenTLS,omitempty"`
	// AdminListen är admin-API:t, standard ":7389".
	AdminListen    string `json:"adminListen,omitempty"`
	AllowAnonymous bool   `json:"allowAnonymous,omitempty"`
	// ServiceAccounts får binda och läsa hela katalogen, till exempel
	// identitetstjänsten. Lösenorden anges som argon2id-hashar (HashPassword).
	ServiceAccounts []ServiceAccount `json:"serviceAccounts,omitempty"`
	// SyncClients är namnen på klientcertifikat (från dirigentens CA) som
	// får hämta NT-hashar och nya lösenord via /v1/sync, till exempel
	// Samba AD (se ADR 0008).
	SyncClients []string `json:"syncClients,omitempty"`
}

// ServiceAccount är ett tjänstekonto, cn=<Name>,ou=services,<bas>.
type ServiceAccount struct {
	Name         string `json:"name"`
	PasswordHash string `json:"passwordHash"`
}

// Service är LDAP-tjänsten.
var Service = svc.Service{
	Name:        "ldap",
	Description: "katalog med företagets användare och grupper",
	Run:         run,
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if cfg.Domain == "" {
		return errors.New("domain saknas")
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
		return fmt.Errorf("läs certifikat: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(must(env.File("ca.crt"))) {
		return errors.New("ca.crt saknas eller är ogiltig")
	}

	ls := NewLDAPServer(dir, cfg.Domain, cfg.AllowAnonymous, env.Log)
	ls.Services = map[string]string{}
	for _, a := range cfg.ServiceAccounts {
		ls.Services[strings.ToLower(a.Name)] = a.PasswordHash
	}
	errc := make(chan error, 3)
	var stops []func()

	if cfg.Listen != "-" {
		plain, err := ls.Server()
		if err != nil {
			return err
		}
		go func() { errc <- plain.Run(cfg.Listen) }()
		stops = append(stops, func() { _ = plain.Stop() })
	}
	ldaps, err := ls.Server()
	if err != nil {
		return err
	}
	ldapsTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	go func() { errc <- ldaps.Run(cfg.ListenTLS, gldap.WithTLSConfig(ldapsTLS)) }()
	stops = append(stops, func() { _ = ldaps.Stop() })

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
	stops = append(stops, func() { _ = admin.Close() })

	env.Log.Info("lyssnar", "ldap", cfg.Listen, "ldaps", cfg.ListenTLS, "admin", cfg.AdminListen, "bas", BaseDN(cfg.Domain))
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-errc:
	}
	for _, stop := range stops {
		stop()
	}
	return err
}

func must(b []byte, err error) []byte {
	if err != nil {
		return nil
	}
	return b
}
