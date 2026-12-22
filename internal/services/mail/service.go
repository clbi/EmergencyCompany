// Package mail is the company's own mail (ADR 0032). It runs next to two
// finished programs on a podman network of their own: Stalwart, which is the
// mail server, and Roundcube, which is the webmail. This service gives the
// mail server its settings, puts HTTPS and the company's sign-in in front of
// the webmail, and answers the conductor's questions about the mail.
package mail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/svc"
	"github.com/clbi/emergencycompany/internal/weblogin"
)

// Config is the service's config.json.
type Config struct {
	// Listen is the webmail's address, default ":8443".
	Listen string `json:"listen,omitempty"`
	// Admin is the address of the API for the conductor, default ":7444". It
	// requires a client certificate from the conductor's CA.
	Admin string `json:"admin,omitempty"`
	// Domain is the part of the addresses after the @.
	Domain string `json:"domain"`
	// Host is the mail server's name, for example mail.example.com.
	Host string `json:"host"`
	// OIDC is the sign-in to the webmail. Everyone in the directory may sign in.
	OIDC *oidcclient.Config `json:"oidc"`
	// Server is the mail server's management API, for example http://ec-mail:8080.
	Server string `json:"server"`
	// Webmail is Roundcube, for example http://ec-roundcube.
	Webmail   string    `json:"webmail"`
	Directory Directory `json:"directory"`
	// Relay sends all mail to others through another mail server.
	Relay *Relay `json:"relay,omitempty"`
}

// Directory is how the mail server reads the directory. The password is in
// directory.password in the mail server's configuration directory.
type Directory struct {
	URL    string `json:"url"`
	BaseDN string `json:"baseDN"`
	BindDN string `json:"bindDN"`
}

// Relay is another mail server. The password is in relay.password in the mail
// server's configuration directory. Port 465 means TLS from the start.
type Relay struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
}

const noReplyName = "noreply"

func (c Config) noReply() string { return noReplyName + "@" + c.Domain }

// Service is the mail. It reads config.json, tls.crt and tls.key, ca.crt (the
// company CA, for the identity service), admin-ca.crt (the conductor's CA) and
// admin.password (the mail server's administrator).
var Service = svc.Service{
	Name:        "mail",
	Description: "the settings of the company's mail server, and sign-in to the webmail",
	Run:         run,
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

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if cfg.OIDC == nil || cfg.Domain == "" || cfg.Host == "" {
		return errors.New("oidc, domain or host is missing")
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8443"
	}
	if cfg.Admin == "" {
		cfg.Admin = ":7444"
	}
	companyCA, err := pool(env, "ca.crt")
	if err != nil {
		return err
	}
	adminCA, err := pool(env, "admin-ca.crt")
	if err != nil {
		return err
	}
	pw, err := env.File("admin.password")
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
	if err != nil {
		return err
	}
	oidc := oidcclient.New(*cfg.OIDC, &http.Client{Timeout: 15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: companyCA, MinVersion: tls.VersionTLS12}}})
	s, err := newServer(cfg, strings.TrimSpace(string(pw)), weblogin.New(oidc, nil, "ec_mail", env.Log), env.Log)
	if err != nil {
		return err
	}
	servers := []*http.Server{
		{Addr: cfg.Listen, Handler: s.web(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}},
		{Addr: cfg.Admin, Handler: s.api(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: adminCA,
			ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}},
	}
	errc := make(chan error, len(servers))
	for _, hs := range servers {
		hs.ReadHeaderTimeout = 10 * time.Second
		go func() { errc <- hs.ListenAndServeTLS("", "") }()
	}
	go s.configure(ctx, ownNetworks())
	env.Log.Info("listening", "address", cfg.Listen, "admin", cfg.Admin)
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var errs []error
		for _, hs := range servers {
			errs = append(errs, hs.Shutdown(sctx))
		}
		return errors.Join(errs...)
	case err := <-errc:
		return err
	}
}

// ownNetworks are the networks this container is on, where the webmail is too.
func ownNetworks() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			out = append(out, p.Masked().String())
		}
	}
	return out
}

type server struct {
	cfg   Config
	admin *admin
	auth  *weblogin.Auth
	proxy *httputil.ReverseProxy
	log   *slog.Logger
	retry time.Duration

	mu sync.Mutex
	// ready is true when the mail server has got its settings; until then problem
	// says what is wrong.
	ready   bool
	problem string

	passwords passwords
}

func newServer(cfg Config, password string, auth *weblogin.Auth, log *slog.Logger) (*server, error) {
	target, err := url.Parse(cfg.Webmail)
	if err != nil || target.Host == "" {
		return nil, fmt.Errorf("invalid address for the webmail: %q", cfg.Webmail)
	}
	s := &server{cfg: cfg, auth: auth, log: log, retry: 5 * time.Second, problem: "the mail server is starting",
		admin: &admin{url: strings.TrimSuffix(cfg.Server, "/"), password: password, hc: &http.Client{Timeout: 30 * time.Second}}}
	s.passwords.make = func(ctx context.Context, user string) (string, error) {
		return s.admin.appPassword(ctx, user+"@"+cfg.Domain, "webmail", time.Now().Add(2*passwordLife))
	}
	s.proxy = &httputil.ReverseProxy{
		ErrorLog: log2discard,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
			r.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				log.Warn("the webmail does not answer", "error", err)
			}
			http.Error(w, "The webmail does not answer right now. Try again in a while.", http.StatusBadGateway)
		},
	}
	return s, nil
}

var log2discard = log.New(io.Discard, "", 0)

// configure gives the mail server its settings, and tries until it works.
func (s *server) configure(ctx context.Context, trusted []string) {
	for {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		err := s.admin.configure(cctx, s.cfg, trusted)
		cancel()
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		changed := err != nil && s.problem != err.Error()
		s.ready, s.problem = err == nil, ""
		if err != nil {
			s.problem = err.Error()
		}
		s.mu.Unlock()
		if err == nil {
			s.log.Info("the mail server has its settings", "domain", s.cfg.Domain)
			return
		}
		if changed {
			s.log.Warn("the mail server could not be given its settings yet", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.retry):
		}
	}
}

// Status is what the conductor's Email page shows.
type Status struct {
	Ready   bool     `json:"ready"`
	Problem string   `json:"problem,omitempty"`
	Queue   []Queued `json:"queue"`
}

// Account is an account that the conductor sends from.
type Account struct {
	Address  string `json:"address"`
	Password string `json:"password"`
}

// api is the API for the conductor.
//
//	GET  /v1/status           -> Status
//	POST /v1/sender           -> Account, with a new password
func (s *server) api() http.Handler {
	mux := http.NewServeMux()
	fail := func(w http.ResponseWriter, err error) {
		s.log.Warn("the mail server's API", "error", err)
		weblogin.WriteJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
	}
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		st := s.status()
		if st.Ready {
			q, err := s.admin.queue(r.Context())
			if err != nil {
				st.Ready, st.Problem = false, "the mail server does not answer: "+err.Error()
			} else {
				st.Queue = q
			}
		}
		weblogin.WriteJSON(w, http.StatusOK, st)
	})
	mux.HandleFunc("POST /v1/sender", func(w http.ResponseWriter, r *http.Request) {
		pw, err := s.admin.appPassword(r.Context(), s.cfg.noReply(), "conductor", time.Time{})
		if err != nil {
			fail(w, err)
			return
		}
		weblogin.WriteJSON(w, http.StatusOK, Account{Address: s.cfg.noReply(), Password: pw})
	})
	return mux
}

func (s *server) status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Status{Ready: s.ready, Problem: s.problem, Queue: []Queued{}}
}
