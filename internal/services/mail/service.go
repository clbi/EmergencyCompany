// Package mail is the company's own mail (ADR 0032). It runs next to Stalwart,
// which is the mail server, on a podman network of their own. This service
// gives the mail server its settings, is the webmail (ADR 0046), and answers the
// conductor's questions about the mail.
package mail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	// Company is the company's name, shown on the page.
	Company string `json:"company"`
	// Domain is the part of the addresses after the @.
	Domain string `json:"domain"`
	// Host is the mail server's name, for example mail.example.com.
	Host string `json:"host"`
	// OIDC is the sign-in to the webmail. Everyone in the directory may sign in.
	OIDC *oidcclient.Config `json:"oidc"`
	// Server is the mail server's management API, for example http://ec-mail:8080.
	Server    string    `json:"server"`
	Directory Directory `json:"directory"`
	// Relay sends all mail to others through another mail server.
	Relay *Relay `json:"relay,omitempty"`
}

// Directory is how the mail server and the webmail read the directory. The
// password is in directory.password in the configuration directory of each.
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
// company CA, for the identity service), admin-ca.crt (the conductor's CA, also
// for the directory), admin.password (the mail server's administrator) and
// directory.password. It stores nothing.
var Service = svc.Service{
	Name:        "mail",
	Description: "the settings of the company's mail server, and the webmail",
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
	dirPassword, err := env.File("directory.password")
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
	if err != nil {
		return err
	}
	oidc := oidcclient.New(*cfg.OIDC, &http.Client{Timeout: 15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: companyCA, MinVersion: tls.VersionTLS12}}})
	dir := &ldapDirectory{cfg: cfg.Directory, password: strings.TrimSpace(string(dirPassword)), tls: &tls.Config{RootCAs: adminCA, MinVersion: tls.VersionTLS12}}
	s := newServer(cfg, strings.TrimSpace(string(pw)), dir, oidc, env.Log)
	servers := []*http.Server{
		{Addr: cfg.Listen, Handler: s.web(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}},
		{Addr: cfg.Admin, Handler: s.api(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: adminCA,
			ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}},
	}
	errc := make(chan error, len(servers))
	for _, hs := range servers {
		hs.ReadHeaderTimeout, hs.IdleTimeout = 10*time.Second, 2*time.Minute
		go func() { errc <- hs.ListenAndServeTLS("", "") }()
	}
	go s.configure(ctx, ownNetworks())
	go s.syncLoop(ctx, syncEvery)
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

// ownNetworks are the networks this container is on.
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
	dir   directory
	log   *slog.Logger
	retry time.Duration

	mu sync.Mutex
	// ready is true when the mail server has got its settings; until then problem
	// says what is wrong.
	ready   bool
	problem string
	// busy has a lock for each person, held while an email is sent.
	busy map[string]*sync.Mutex

	sessions *sessions
	// syncing is held while the directory is read.
	syncing sync.Mutex
	// people is the directory as it was last read, nil before that.
	people atomic.Pointer[staff]
}

func newServer(cfg Config, password string, dir directory, oidc *oidcclient.Client, log *slog.Logger) *server {
	s := &server{cfg: cfg, dir: dir, log: log, retry: 5 * time.Second, problem: "the mail server is starting",
		auth: weblogin.New(oidc, nil, cookie, log), busy: map[string]*sync.Mutex{},
		admin: &admin{url: strings.TrimSuffix(cfg.Server, "/"), password: password, hc: &http.Client{Timeout: 10 * time.Minute}}}
	s.sessions = &sessions{s: s, m: map[string]session{}}
	s.auth.KeepSessions(s.sessions, sessionTTL)
	return s
}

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
