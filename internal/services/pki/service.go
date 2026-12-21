package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's config.json.
type Config struct {
	// Name is the CA's name, e.g. "Exempel AB CA".
	Name string `json:"name"`
	// Domain is the company's domain.
	Domain string `json:"domain"`
	// Networks are the company networks in CIDR form.
	Networks []string `json:"networks,omitempty"`
	// BaseURL is the service's public address, e.g. https://pki.exempel.lan.
	BaseURL string `json:"baseURL"`
	// Listen is the address to listen on (default :443).
	Listen string `json:"listen,omitempty"`
	// ServerNames are the names in the service's own certificate; default is
	// the host name in BaseURL.
	ServerNames []string `json:"serverNames,omitempty"`
}

// Policy interprets the domain and the networks.
func (c Config) Policy() (Policy, error) {
	p := Policy{Domain: c.Domain}
	if c.Domain == "" {
		return p, errors.New("domain is missing")
	}
	for _, n := range c.Networks {
		pr, err := netip.ParsePrefix(n)
		if err != nil {
			return p, fmt.Errorf("invalid network %q: %w", n, err)
		}
		p.Networks = append(p.Networks, pr.Masked())
	}
	return p, nil
}

// Server is the PKI service's HTTP part.
type Server struct {
	CA   *CA
	ACME *ACME
	log  *slog.Logger
}

// NewServer opens (or creates) the CA in dataDir.
func NewServer(cfg Config, dataDir string, log *slog.Logger) (*Server, error) {
	pol, err := cfg.Policy()
	if err != nil {
		return nil, err
	}
	name := cfg.Name
	if name == "" {
		name = cfg.Domain + " CA"
	}
	ca, err := LoadOrCreate(dataDir, name, pol)
	if err != nil {
		return nil, err
	}
	acme, err := NewACME(ca, cfg.BaseURL, filepath.Join(dataDir, "acme-konton.json"), log)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Server{CA: ca, ACME: acme, log: log}, nil
}

// SignRequest is the body of POST /v1/sign.
type SignRequest struct {
	CSR          string `json:"csr"`
	ValidityDays int    `json:"validityDays,omitempty"`
	// Client gives a client certificate with ClientName as name instead
	// of a server certificate with the CSR's names.
	Client     bool   `json:"client,omitempty"`
	ClientName string `json:"clientName,omitempty"`
}

// SignResponse is the answer from POST /v1/sign.
type SignResponse struct {
	Certificate string `json:"certificate"`
	CA          string `json:"ca"`
}

// Handler is all endpoints. /v1/ requires a client certificate
// verified against the admin CA (the conductor's CA).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.ACME.Register(mux)
	mux.HandleFunc("GET /ca.crt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="ca.crt"`)
		_, _ = w.Write(s.CA.PEM())
	})
	mux.HandleFunc("POST /v1/sign", s.sign)
	return mux
}

func (s *Server) sign(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	var req SignRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	block, _ := pem.Decode([]byte(req.CSR))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		http.Error(w, "csr must be a PEM-encoded CERTIFICATE REQUEST", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		http.Error(w, "invalid CSR: "+err.Error(), http.StatusBadRequest)
		return
	}
	validity := time.Duration(req.ValidityDays) * 24 * time.Hour
	var cert *x509.Certificate
	if req.Client {
		cert, err = s.CA.SignClient(csr, req.ClientName, validity)
	} else {
		cert, err = s.CA.Sign(csr, validity, nil)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	s.log.Info("certificate issued", "name", append(append([]string{cert.Subject.CommonName}, cert.DNSNames...), ipStrings(cert.IPAddresses)...),
		"requester", r.TLS.VerifiedChains[0][0].Subject.CommonName, "valid_until", cert.NotAfter)
	writeJSON(w, http.StatusOK, SignResponse{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		CA:          string(s.CA.PEM()),
	})
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

// ServerCertificate issues the service's own TLS certificate from the CA.
func (s *Server) ServerCertificate(names []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.CertificateRequest{}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert, err := s.CA.Sign(csr, 90*24*time.Hour, nil)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{cert.Raw, s.CA.Cert.Raw}, PrivateKey: key, Leaf: cert}, nil
}

// TLSConfig gives the server's TLS settings: its own certificate that is renewed
// automatically and optional verification of client certificates against adminCAs.
func (s *Server) TLSConfig(names []string, adminCAs *x509.CertPool) (*tls.Config, error) {
	cur, err := s.ServerCertificate(names)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  adminCAs,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			defer mu.Unlock()
			// Renew when less than a third of the validity remains.
			if time.Until(cur.Leaf.NotAfter) < 30*24*time.Hour {
				if c, err := s.ServerCertificate(names); err == nil {
					cur = c
				}
			}
			c := cur
			return &c, nil
		},
	}, nil
}

// Service is the PKI service. It reads config.json and admin-ca.crt
// (the conductor's CA, for the admin API) from the configuration directory and
// saves the CA key and ACME accounts in the data directory.
var Service = svc.Service{
	Name:        "pki",
	Description: "the company's certificate authority with ACME",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		if cfg.Listen == "" {
			cfg.Listen = ":443"
		}
		names := cfg.ServerNames
		if len(names) == 0 {
			h, err := hostOf(cfg.BaseURL)
			if err != nil {
				return err
			}
			names = []string{h}
		}
		srv, err := NewServer(cfg, env.DataDir, env.Log)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if b, err := env.File("admin-ca.crt"); err == nil {
			if !pool.AppendCertsFromPEM(b) {
				return errors.New("admin-ca.crt contains no certificate")
			}
		} else {
			env.Log.Warn("admin-ca.crt missing; the admin API is off")
		}
		tc, err := srv.TLSConfig(names, pool)
		if err != nil {
			return err
		}
		hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, TLSConfig: tc}
		errc := make(chan error, 1)
		go func() { errc <- hs.ListenAndServeTLS("", "") }()
		env.Log.Info("listening", "address", cfg.Listen, "ca", srv.CA.Cert.Subject.CommonName, "domain", cfg.Domain)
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

func hostOf(base string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid baseURL %q", base)
	}
	return u.Hostname(), nil
}
