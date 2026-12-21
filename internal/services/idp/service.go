package idp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"path/filepath"
	"time"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Service is the identity service. It reads config.json, tls.crt, tls.key and
// ca.crt (for LDAPS) from the configuration directory and stores its
// signing key in the data directory.
var Service = svc.Service{
	Name:        "idp",
	Description: "identity service (OpenID Connect) with sign-in against the directory",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		if cfg.Listen == "" {
			cfg.Listen = ":443"
		}
		dir := &LDAPDirectory{URL: cfg.LDAP, BaseDN: cfg.BaseDN, BindDN: cfg.LDAPBindDN, BindPassword: cfg.LDAPBindPassword}
		if caPEM, err := env.File("ca.crt"); err == nil {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return errors.New("ca.crt contains no certificate")
			}
			dir.TLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
		srv, err := NewServer(cfg, dir, env.DataDir, env.Log)
		if err != nil {
			return err
		}
		cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
		if err != nil {
			return err
		}
		hs := &http.Server{
			Addr:              cfg.Listen,
			Handler:           srv.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		}
		errc := make(chan error, 1)
		go func() { errc <- hs.ListenAndServeTLS("", "") }()
		env.Log.Info("listening", "address", cfg.Listen, "issuer", cfg.Issuer, "apps", len(cfg.Clients))
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return hs.Shutdown(sctx)
		case err := <-errc:
			return err
		}
	},
}
