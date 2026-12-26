package main

// The conductor is the environment repo's Git server (ADR 0045): clients fetch
// and push at https://git.<domain>:8443/company.git, and the proposals are on
// the Environment page.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/githttp"
	"github.com/clbi/emergencycompany/internal/plan"
)

const (
	// gitPort is open in the conductor's firewall: brandvagg-dirigent.nft and
	// hostfw.ConductorPorts.
	gitPort = "8443"
	gitRepo = "company.git"
	// gitCert is the certificate's name among the secrets.
	gitCert = "git"
)

// gitHandler answers git clients.
func (m *envStore) gitHandler() http.Handler {
	return &githttp.Server{Dir: m.repo.Dir, Name: gitRepo, Main: company.Branch, Hidden: []string{"refs/ec", "refs/remotes"},
		Realm:       "EmergencyCompany environment repo",
		MainRefused: "main is changed with a proposal: push a branch with another name",
		Authorize:   m.authorizeGit, Pushed: m.pushed, Log: m.log}
}

// serveGit listens for git clients until ctx is done. Before the step "git" has
// got a certificate, nobody can connect.
func (m *envStore) serveGit(ctx context.Context) {
	srv := &http.Server{Addr: ":" + gitPort, Handler: m.gitHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 3 * time.Minute,
		WriteTimeout: 3 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		ErrorLog:  slog.NewLogLogger(m.log.Handler(), slog.LevelDebug),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: m.env.gitCertificate()}}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	for {
		err := srv.ListenAndServeTLS("", "")
		if ctx.Err() != nil || errors.Is(err, http.ErrServerClosed) {
			return
		}
		m.log.Error("the git server cannot listen", "address", srv.Addr, "error", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// gitCertificate gives the certificate that is among the secrets now, so that
// a new one is used without a restart.
func (env *Env) gitCertificate() func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	var mu sync.Mutex
	var pem string
	var cert tls.Certificate
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		crt, key := env.Secrets.value(gitCert+".crt"), env.Secrets.value(gitCert+".key")
		mu.Lock()
		defer mu.Unlock()
		if crt == "" {
			return nil, errors.New("the git server has no certificate yet")
		}
		if crt != pem {
			c, err := tls.X509KeyPair([]byte(crt), []byte(key))
			if err != nil {
				return nil, err
			}
			pem, cert = crt, c
		}
		c := cert
		return &c, nil
	}
}

// conductorAddr gives the conductor's address in the company network, and the
// GUI's address on it.
func (env *Env) conductorAddr(s *conductor.Site) (netip.Addr, string, error) {
	if env.GUIURLs != nil {
		for _, u := range env.GUIURLs() {
			pu, err := url.Parse(u)
			if err != nil {
				continue
			}
			if a, err := netip.ParseAddr(pu.Hostname()); err == nil && s.Addr.Subnet.Contains(a) {
				return a, u, nil
			}
		}
	}
	return netip.Addr{}, "", errors.New("the conductor has no address in the company network")
}

// gitURL is where the environment repo is cloned from, or "" before the step
// "git" is done.
func (env *Env) gitURL() string {
	domain := strings.ToLower(strings.TrimSpace(env.savedAnswer(conductor.QDomain)))
	if domain == "" || !env.stepDone("git") {
		return ""
	}
	return "https://" + net.JoinHostPort(string(conductor.SvcGit)+"."+domain, gitPort) + "/" + gitRepo
}

// gitStep gives the conductor's Git server its certificate and checks that it
// answers.
func (env *Env) gitStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	if env.Env == nil {
		return errors.New("the environment repo does not exist on the conductor (git is missing)")
	}
	addr, _, err := env.conductorAddr(s)
	if err != nil {
		return err
	}
	name := s.Name(conductor.SvcGit)
	sc.Progress(0.3, "getting a certificate for "+name)
	if _, _, err := env.companyCert(ctx, s, gitCert, name, addr.String()); err != nil {
		return err
	}
	_, pool, err := env.companyCA()
	if err != nil {
		return err
	}
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}}}
	at := "https://" + net.JoinHostPort(addr.String(), gitPort) + "/" + gitRepo
	if err := waitFor(ctx, time.Minute, func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, at+"/info/refs?service=git-upload-pack", nil)
		if err != nil {
			return err
		}
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			return errors.New(resp.Status)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("the conductor's Git server does not answer: %w", err)
	}
	sc.Progress(1, fmt.Sprintf("the environment repo can be cloned from https://%s/%s. Create an access key on the Environment page, push a branch, and it becomes a change proposal there.",
		net.JoinHostPort(name, gitPort), gitRepo))
	return nil
}
