package vault

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's config.json.
type Config struct {
	// Listen is the address, default ":443".
	Listen string `json:"listen,omitempty"`
	// Access controls which client certificates reach which secrets in /v1/.
	Access []Access `json:"access"`
	// OIDC is the sign-in for the staff page; without it the page is off.
	OIDC *oidcclient.Config `json:"oidc,omitempty"`
	// Groups, if set, limits the staff page to these groups.
	Groups []string `json:"groups,omitempty"`
	// AdminGroups may also read the services' passwords (everything under
	// "tjanster/") on the staff page. Every view is logged as a warning.
	AdminGroups []string `json:"adminGroups,omitempty"`
}

// Handler builds all of the vault's endpoints. groups and adminGroups are as in
// Config.
func Handler(store *Store, access []Access, oidc *oidcclient.Client, groups, adminGroups []string, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	a := &api{store: store, access: map[string]Access{}, log: log}
	for _, acc := range access {
		a.access[acc.CN] = acc
	}
	mux := http.NewServeMux()
	a.register(mux)
	newWeb(store, oidc, groups, adminGroups, log).register(mux)
	return mux
}

func certPool(b []byte, name string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s contains no certificate", name)
	}
	return pool, nil
}

// Service is the vault. It reads config.json, vault.key (the vault key),
// tls.crt and tls.key, admin-ca.crt (CA for client certificates) and ca.crt
// (the company CA, for the identity service) from the configuration directory.
var Service = svc.Service{
	Name:        "vault",
	Description: "secrets vault for services and shared passwords",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		if cfg.Listen == "" {
			cfg.Listen = ":443"
		}
		kb, err := env.File("vault.key")
		if err != nil {
			return fmt.Errorf("the vault key is missing: %w", err)
		}
		key, err := ParseKey(string(kb))
		if err != nil {
			return err
		}
		store, err := Open(filepath.Join(env.DataDir, "valv.enc"), key)
		if err != nil {
			return err
		}
		tc := &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven}
		if b, err := env.File("admin-ca.crt"); err == nil {
			if tc.ClientCAs, err = certPool(b, "admin-ca.crt"); err != nil {
				return err
			}
		} else {
			env.Log.Warn("admin-ca.crt missing; the API for services is off")
			tc.ClientAuth = tls.NoClientCert
		}
		var oc *oidcclient.Client
		if cfg.OIDC != nil {
			hc := &http.Client{Timeout: 15 * time.Second}
			if b, err := env.File("ca.crt"); err == nil {
				pool, err := certPool(b, "ca.crt")
				if err != nil {
					return err
				}
				hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
			}
			oc = oidcclient.New(*cfg.OIDC, hc)
		}
		cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
		if err != nil {
			return err
		}
		tc.Certificates = []tls.Certificate{cert}
		hs := &http.Server{Addr: cfg.Listen, Handler: Handler(store, cfg.Access, oc, cfg.Groups, cfg.AdminGroups, env.Log),
			ReadHeaderTimeout: 10 * time.Second, TLSConfig: tc}
		errc := make(chan error, 1)
		go func() { errc <- hs.ListenAndServeTLS("", "") }()
		env.Log.Info("listening", "address", cfg.Listen, "secrets", len(store.List("")))
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return hs.Shutdown(sctx)
		case err := <-errc:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		}
	},
}
