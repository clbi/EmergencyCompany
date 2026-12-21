// Package cccp kör CCCP-servern (github.com/clbi/CCCP-Server) som en inbyggd
// tjänst: den tar emot rapporter och SBOM:er från CCCP-skanningen på alla
// företagets maskiner och visar poäng, sårbarheter och vad som ska patchas
// först (ADR 0017).
//
// cccp-server byggs separat och ligger som /cccp-server i tjänsternas
// rotkatalog. Den talar bara http, så tjänsten startar den på loopback och
// lägger TLS med företagets certifikat framför. Databasen är en egen
// PostgreSQL-container på samma podman-nät.
package cccp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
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

// Config är tjänstens konfiguration (/etc/ec/config.json). Certifikaten
// ligger bredvid: tls.crt och tls.key (serverns) och ca.crt (företagets CA,
// som cccp-server litar på när den pratar med identitetstjänsten).
type Config struct {
	// Listen är adressen för https, till exempel :8443 i containern.
	Listen string `json:"listen"`
	// BaseURL är adressen användarna surfar till, https://cccp.<domän>.
	BaseURL string `json:"baseURL"`
	// Database är PostgreSQL-adressen.
	Database string `json:"database"`
	// EnrollmentToken är registreringstoken som maskinerna använder första
	// gången de skickar en rapport.
	EnrollmentToken string `json:"enrollmentToken"`
	// AdminPassword är lösenordet för det lokala kontot admin, reserv när
	// inloggningstjänsten inte fungerar.
	AdminPassword string `json:"adminPassword"`
	// OIDC är inloggning via identitetstjänsten, eller nil.
	OIDC *OIDC `json:"oidc,omitempty"`
	// VulnOffline stänger av nattlig hämtning av sårbarhetsdata.
	VulnOffline bool `json:"vulnOffline,omitempty"`
	// Backend är där cccp-server lyssnar i containern, standard
	// 127.0.0.1:8080.
	Backend string `json:"backend,omitempty"`
}

// OIDC är cccp-servers klient i identitetstjänsten.
type OIDC struct {
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"clientID"`
	ClientSecret string   `json:"clientSecret"`
	AdminGroups  []string `json:"adminGroups"`
	ReaderGroups []string `json:"readerGroups,omitempty"`
}

// Binary är cccp-server. EC_CCCP_BIN skriver över det, för tester.
const Binary = "/cccp-server"

// defaultBackend är där cccp-server lyssnar i containern.
const defaultBackend = "127.0.0.1:8080"

func (c Config) backend() string {
	if c.Backend != "" {
		return c.Backend
	}
	return defaultBackend
}

// Service är CCCP-servern som inbyggd tjänst.
var Service = svc.Service{
	Name:        "cccp",
	Description: "CCCP-server: efterlevnad, sårbarheter och patchprioritet",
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
			Handler:           Proxy(cfg.backend()),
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

// Proxy skickar vidare till cccp-server på backend.
func Proxy(backend string) http.Handler {
	u := &url.URL{Scheme: "http", Host: backend}
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.SetXForwarded()
			r.Out.Host = r.In.Host
		},
		FlushInterval: -1,
	}
}

// Env ger miljövariablerna till cccp-server.
func Env(cfg Config, configDir, dataDir string) ([]string, error) {
	for _, a := range []string{cfg.Listen, cfg.backend()} {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return nil, fmt.Errorf("ogiltig adress %q", a)
		}
	}
	if u, err := url.Parse(cfg.BaseURL); err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" {
		return nil, fmt.Errorf("ogiltig adress %q, ange till exempel https://cccp.exempel.se", cfg.BaseURL)
	}
	if u, err := url.Parse(cfg.Database); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("databasen måste vara en postgres://-adress")
	}
	if len(cfg.EnrollmentToken) < 24 {
		return nil, errors.New("registreringstoken måste vara minst 24 tecken")
	}
	if cfg.AdminPassword == "" && cfg.OIDC == nil {
		return nil, errors.New("ange ett adminlösenord eller inloggning via identitetstjänsten")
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
		// Systemets CA:er och företagets (ca.crt i /etc/ec), så att
		// cccp-server når både identitetstjänsten och internet.
		"SSL_CERT_DIR=/etc/ssl/certs:" + configDir,
	}
	if o := cfg.OIDC; o != nil {
		if o.Issuer == "" || o.ClientID == "" || o.ClientSecret == "" || len(o.AdminGroups) == 0 {
			return nil, errors.New("OIDC kräver issuer, klient, hemlighet och minst en admingrupp")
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
