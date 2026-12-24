// Package cccp runs the CCCP server (github.com/clbi/CCCP-Server) as a built-in
// service: it receives reports and SBOMs from the CCCP scan on all the
// company's machines and shows scores, vulnerabilities and what to patch
// first (ADR 0017).
//
// cccp-server is built separately and sits as /cccp-server in the services'
// root directory. It only speaks http, so the service starts it on loopback and
// puts TLS with the company's certificate in front. The database is a separate
// PostgreSQL container on the same podman network.
package cccp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's configuration (/etc/ec/config.json). The certificates
// are next to it: tls.crt and tls.key (the server's) and ca.crt (the company's CA,
// which cccp-server trusts when it talks to the identity service).
type Config struct {
	// Listen is the address for https, for example :8443 in the container.
	Listen string `json:"listen"`
	// BaseURL is the address users browse to, https://cccp.<domain>.
	BaseURL string `json:"baseURL"`
	// Database is the PostgreSQL address.
	Database string `json:"database"`
	// EnrollmentToken is the enrolment token the machines use the first
	// time they send a report.
	EnrollmentToken string `json:"enrollmentToken"`
	// AdminPassword is the password for the local account admin, a fallback when
	// the sign-in service does not work.
	AdminPassword string `json:"adminPassword"`
	// OIDC is sign-in via the identity service, or nil.
	OIDC *OIDC `json:"oidc,omitempty"`
	// VulnOffline turns off the nightly download of vulnerability data.
	VulnOffline bool `json:"vulnOffline,omitempty"`
	// Backend is where cccp-server listens in the container, by default
	// 127.0.0.1:8080.
	Backend string `json:"backend,omitempty"`
}

// OIDC is cccp-server's client in the identity service.
type OIDC struct {
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"clientID"`
	ClientSecret string   `json:"clientSecret"`
	AdminGroups  []string `json:"adminGroups"`
	ReaderGroups []string `json:"readerGroups,omitempty"`
}

// Binary is cccp-server. EC_CCCP_BIN overrides it, for tests.
const Binary = "/cccp-server"

// defaultBackend is where cccp-server listens in the container.
const defaultBackend = "127.0.0.1:8080"

func (c Config) backend() string {
	if c.Backend != "" {
		return c.Backend
	}
	return defaultBackend
}

// Service is the CCCP server as a built-in service.
var Service = svc.Service{
	Name:        "cccp",
	Description: "CCCP server: compliance, vulnerabilities and patch priority",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		vars, err := Env(cfg, env.ConfigDir, env.DataDir)
		if err != nil {
			return err
		}
		for _, d := range []string{"vuln", "tmp"} {
			if err := os.MkdirAll(filepath.Join(env.DataDir, d), 0o750); err != nil {
				return err
			}
		}
		cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
		if err != nil {
			return fmt.Errorf("certifikat: %w", err)
		}
		bin := os.Getenv("EC_CCCP_BIN")
		if bin == "" {
			bin = Binary
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin)
		cmd.Env = vars
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 10 * time.Second
		env.Log.Info("starting the cccp server", "address", cfg.BaseURL, "oidc", cfg.OIDC != nil)
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("cccp-server: %w", err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()

		srv := &http.Server{
			Addr:              cfg.Listen,
			Handler:           Proxy(cfg.backend(), env.Log),
			TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
			ReadHeaderTimeout: 10 * time.Second,
		}
		errc := make(chan error, 1)
		go func() { errc <- srv.ListenAndServeTLS("", "") }()
		select {
		case err = <-done:
			if err == nil {
				err = errors.New("cccp-server avslutades")
			}
			err = fmt.Errorf("cccp-server: %w", err)
		case err = <-errc:
			cancel()
			<-done
		case <-ctx.Done():
			<-done
		}
		shutdown, c := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer c()
		_ = srv.Shutdown(shutdown)
		if ctx.Err() != nil && err == nil {
			return ctx.Err()
		}
		return err
	},
}

// notAnswering is shown while cccp-server is not listening: while it opens its
// database and looks up the sign-in service, or when it cannot. Without it the
// browser shows a blank page.
const notAnswering = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">%s
<title>CCCP Server is not answering</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:15vh auto;padding:0 1rem}</style></head>
<body><h1>CCCP Server is not answering</h1>
<p>It is starting, or cannot start. It needs its database and the sign-in service.%s</p>
<p>If this page stays for more than a few minutes, open <b>Computers</b> in the conductor and press <b>Show log</b> for <b>cccp</b>.</p>
</body></html>
`

// Proxy forwards to cccp-server on backend.
func Proxy(backend string, log *slog.Logger) http.Handler {
	u := &url.URL{Scheme: "http", Host: backend}
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.SetXForwarded()
			r.Out.Host = r.In.Host
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				log.Warn("cccp-server does not answer", "error", err)
			}
			w.Header().Set("Cache-Control", "no-store")
			if !strings.Contains(r.Header.Get("Accept"), "text/html") {
				http.Error(w, "CCCP Server does not answer right now.", http.StatusBadGateway)
				return
			}
			// Only a page can be asked for again, not a sent form.
			var refresh, says string
			if r.Method == http.MethodGet {
				refresh, says = `<meta http-equiv="refresh" content="5">`, " This page tries again by itself."
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprintf(w, notAnswering, refresh, says)
		},
	}
}

// Env returns the environment variables for cccp-server.
func Env(cfg Config, configDir, dataDir string) ([]string, error) {
	for _, a := range []string{cfg.Listen, cfg.backend()} {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return nil, fmt.Errorf("invalid address %q", a)
		}
	}
	if u, err := url.Parse(cfg.BaseURL); err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" {
		return nil, fmt.Errorf("invalid address %q, give for example https://cccp.example.com", cfg.BaseURL)
	}
	if u, err := url.Parse(cfg.Database); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("the database must be a postgres:// address")
	}
	if len(cfg.EnrollmentToken) < 24 {
		return nil, errors.New("the enrolment token must be at least 24 characters")
	}
	if cfg.AdminPassword == "" && cfg.OIDC == nil {
		return nil, errors.New("give an admin password or sign-in via the identity service")
	}
	e := []string{
		"CCCP_LISTEN=" + cfg.backend(),
		"CCCP_BASE_URL=" + strings.TrimSuffix(cfg.BaseURL, "/"),
		"CCCP_DATABASE_URL=" + cfg.Database,
		"CCCP_DATA_DIR=" + filepath.Join(dataDir, "vuln"),
		"CCCP_ENROLLMENT_TOKEN=" + cfg.EnrollmentToken,
		"CCCP_ADMIN_USER=admin",
		"CCCP_ADMIN_PASSWORD=" + cfg.AdminPassword,
		"CCCP_VULN_OFFLINE=" + fmt.Sprint(cfg.VulnOffline),
		"TMPDIR=" + filepath.Join(dataDir, "tmp"),
		"HOME=" + dataDir,
		// The system's CAs and the company's (ca.crt in /etc/ec), so that
		// cccp-server reaches both the identity service and the internet.
		"SSL_CERT_DIR=/etc/ssl/certs:" + configDir,
	}
	if o := cfg.OIDC; o != nil {
		if o.Issuer == "" || o.ClientID == "" || o.ClientSecret == "" || len(o.AdminGroups) == 0 {
			return nil, errors.New("OIDC needs issuer, client, secret and at least one admin group")
		}
		e = append(e,
			"CCCP_OIDC_ISSUER="+o.Issuer,
			"CCCP_OIDC_CLIENT_ID="+o.ClientID,
			"CCCP_OIDC_CLIENT_SECRET="+o.ClientSecret,
			"CCCP_OIDC_ROLE_CLAIM=groups",
			"CCCP_OIDC_SCOPES=openid,profile,email,groups",
			"CCCP_OIDC_ADMIN_VALUES="+strings.Join(o.AdminGroups, ","),
			"CCCP_OIDC_READER_VALUES="+strings.Join(o.ReaderGroups, ","),
		)
	}
	return e, nil
}
