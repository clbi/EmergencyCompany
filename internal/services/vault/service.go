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

// Config är tjänstens config.json.
type Config struct {
	// Listen är adressen, standard ":443".
	Listen string `json:"listen,omitempty"`
	// Access styr vilka klientcertifikat som når vilka hemligheter i /v1/.
	Access []Access `json:"access"`
	// OIDC är inloggningen för personalens sida; utan den är sidan avstängd.
	OIDC *oidcclient.Config `json:"oidc,omitempty"`
	// Groups begränsar, om angivet, personalens sida till dessa grupper.
	Groups []string `json:"groups,omitempty"`
	// AdminGroups får dessutom läsa tjänsternas lösenord (allt under
	// "tjanster/") på personalens sida. Varje visning loggas som varning.
	AdminGroups []string `json:"adminGroups,omitempty"`
}

// Handler bygger valvets alla endpoints. groups och adminGroups är som i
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
		return nil, fmt.Errorf("%s innehåller inget certifikat", name)
	}
	return pool, nil
}

// Service är valvet. Det läser config.json, vault.key (valvnyckeln),
// tls.crt och tls.key, admin-ca.crt (CA för klientcertifikat) och ca.crt
// (företagets CA, för identitetstjänsten) från konfigurationskatalogen.
var Service = svc.Service{
	Name:        "vault",
	Description: "hemlighetsvalv för tjänster och delade lösenord",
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
			return fmt.Errorf("valvnyckeln saknas: %w", err)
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
			env.Log.Warn("admin-ca.crt saknas; API:t för tjänster är avstängt")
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
		env.Log.Info("lyssnar", "adress", cfg.Listen, "hemligheter", len(store.List("")))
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
