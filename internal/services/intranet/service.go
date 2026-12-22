// Package intranet is the staff's start page: it explains which services the
// company has and how to use them, and lists everyone in the directory with
// phone number, role, email and a link to the chat (ADR 0027).
package intranet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"github.com/clbi/emergencycompany/internal/docstore"
	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's config.json.
type Config struct {
	// Listen is the address, default ":443".
	Listen string `json:"listen,omitempty"`
	// Admin is the address of the API where the conductor publishes documents.
	// It requires a client certificate from the conductor's CA.
	Admin string `json:"admin,omitempty"`
	// OIDC is the sign-in. Everyone in the directory may sign in.
	OIDC *oidcclient.Config `json:"oidc"`
	// AdminGroups may change the settings on the page.
	AdminGroups []string   `json:"adminGroups,omitempty"`
	Directory   LDAPConfig `json:"directory"`
	Guide       Guide      `json:"guide"`
}

// Guide is what the page tells about the company's services. A service whose
// field is empty is left out.
type Guide struct {
	Company string `json:"company"`
	// Web addresses, for example https://chatt.example.com.
	SignIn string `json:"signIn"`
	Chat   string `json:"chat,omitempty"`
	Vault  string `json:"vault,omitempty"`
	VPN    string `json:"vpn,omitempty"`
	// FileServer is the file server's name, for example filer.example.com.
	FileServer string `json:"fileServer,omitempty"`
	// Devices is the page that sets up a user's own phone or computer.
	Devices string `json:"devices,omitempty"`
	// WiFi is the network's name and WiFiServer the name in its certificate.
	WiFi       string `json:"wifi,omitempty"`
	WiFiServer string `json:"wifiServer,omitempty"`
	// Mail is the webmail's web address and MailServer the server's name, when
	// the company has its own mail (ADR 0032).
	Mail       string `json:"mail,omitempty"`
	MailServer string `json:"mailServer,omitempty"`
	// Microsoft365 says whether the company uses Microsoft 365 for email and Teams.
	Microsoft365 bool `json:"microsoft365,omitempty"`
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

// Service is the intranet. It reads config.json, tls.crt and tls.key, ca.crt
// (the company CA, for the identity service) and directory-ca.crt (the
// conductor's CA, for the directory) from the configuration directory.
var Service = svc.Service{
	Name:        "intranet",
	Description: "the staff's start page with a guide to the services and the contact list",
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
	settings, err := openSettings(filepath.Join(env.DataDir, "settings.json"))
	if err != nil {
		return err
	}
	docs, err := docstore.Open(filepath.Join(env.DataDir, "documents"))
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
	if err != nil {
		return err
	}
	oidc := oidcclient.New(*cfg.OIDC, &http.Client{Timeout: 15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: companyCA, MinVersion: tls.VersionTLS12}}})
	dir := &ldapDirectory{cfg: cfg.Directory, tls: &tls.Config{RootCAs: directoryCA, MinVersion: tls.VersionTLS12}}
	hs := &http.Server{Addr: cfg.Listen, Handler: newServer(cfg.Guide, cfg.AdminGroups, dir, settings, docs, oidc, env.Log).handler(),
		ReadHeaderTimeout: 10 * time.Second, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	servers := []*http.Server{hs}
	if cfg.Admin != "" {
		servers = append(servers, &http.Server{Addr: cfg.Admin, Handler: documentsAPI(docs, env.Log), ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: directoryCA, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}})
	}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func() { errc <- s.ListenAndServeTLS("", "") }()
	}
	env.Log.Info("listening", "address", cfg.Listen, "admin", cfg.Admin)
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var errs []error
		for _, s := range servers {
			errs = append(errs, s.Shutdown(sctx))
		}
		return errors.Join(errs...)
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
