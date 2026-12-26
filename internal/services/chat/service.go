// Package chat is the company's own chat: channels, one channel per group in
// the directory, and direct messages, on a web page that is updated as
// messages arrive. It replaces Mattermost.
package chat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/svc"
)

// syncEvery is how often the people and groups are read from the directory. A
// disabled account is signed out within this time.
const syncEvery = 2 * time.Minute

// Config is the service's config.json.
type Config struct {
	// Listen is the address, default ":443".
	Listen string `json:"listen,omitempty"`
	// Company is the company's name, shown on the page.
	Company string `json:"company"`
	// OIDC is the sign-in. Everyone in the directory may sign in.
	OIDC *oidcclient.Config `json:"oidc"`
	// AdminGroup is the group in the directory whose members are
	// administrators in the chat.
	AdminGroup string     `json:"adminGroup"`
	Directory  LDAPConfig `json:"directory"`
}

func pool(env *svc.Env, name string) (*x509.CertPool, error) {
	b, err := env.File(name)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s contains no certificate", name)
	}
	return p, nil
}

// Service is the chat. It reads config.json, tls.crt and tls.key, ca.crt (the
// company CA, for the identity service) and directory-ca.crt (the conductor's
// CA, for the directory) from the configuration directory. Everything it
// stores is in the data directory.
var Service = svc.Service{
	Name:        "chat",
	Description: "the company's chat",
	Run:         run,
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if cfg.OIDC == nil {
		return errors.New("oidc is missing")
	}
	if cfg.Listen == "" {
		cfg.Listen = ":443"
	}
	companyCA, err := pool(env, "ca.crt")
	if err != nil {
		return err
	}
	directoryCA, err := pool(env, "directory-ca.crt")
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
	if err != nil {
		return err
	}
	st, err := openStore(filepath.Join(env.DataDir, "chat.db"))
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	oidc := oidcclient.New(*cfg.OIDC, &http.Client{Timeout: 15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: companyCA, MinVersion: tls.VersionTLS12}}})
	dir := &ldapDirectory{cfg: cfg.Directory, adminGroup: cfg.AdminGroup, tls: &tls.Config{RootCAs: directoryCA, MinVersion: tls.VersionTLS12}}
	s := newServer(cfg.Company, st, dir, oidc, env.Log)
	if s.push, err = openPusher(st, env.DataDir, cfg.OIDC.RedirectURL, env.Log); err != nil {
		env.Log.Error("notifications to phones and closed pages are off", "error", err)
	} else {
		defer s.push.close()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go s.syncLoop(ctx, syncEvery)
	go s.sweepLoop(ctx)

	hs := &http.Server{Addr: cfg.Listen, Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServeTLS("", "") }()
	env.Log.Info("listening", "address", cfg.Listen)
	select {
	case <-ctx.Done():
		// The open streams would otherwise keep the server waiting.
		s.hub.close()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return hs.Shutdown(sctx)
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
