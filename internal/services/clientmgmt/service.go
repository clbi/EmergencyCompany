// Package klient is client management: it receives the client agents on
// the company's Windows, Mac and Linux computers and gives them policies,
// update settings, programs, Wi-Fi, shares and certificates for
// socd (see ADR 0008 and ADR 0015).
package clientmgmt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's configuration. In /etc/ec there are also tls.crt and
// tls.key (from the company PKI), foretags-ca.crt, admin-ca.crt (the conductor's
// CA) and admin.crt and admin.key (client certificate from the conductor's CA,
// for the company PKI).
type Config struct {
	// URL is client management's address, for example https://klient.exempel.se.
	URL string `json:"url"`
	// IP is the address the service listens on (80, 443 and AdminPort).
	IP string `json:"ip"`
	// AdminPort is the conductor's API, default 7444 (the host agent has 7443 on all addresses).
	AdminPort int `json:"adminPort,omitempty"`
	// Token is the installation token in setup.ps1.
	Token string `json:"token"`
	// PKI is the company PKI, for example https://pki.exempel.se.
	PKI string `json:"pki,omitempty"`
	// Socd is where the computers send their logs, if socd exists.
	Socd *clientapi.Socd `json:"socd,omitempty"`
	// Policy applies until the conductor sets another via the API.
	Policy clientapi.Policy `json:"policy"`
	// BuiltinDir has ec-klient.exe and socd-agent.exe, default /windows.
	BuiltinDir string `json:"builtinDir,omitempty"`
	// UnixDir has the agents for Mac and Linux, default /klienter.
	UnixDir string `json:"unixDir,omitempty"`
	// VPN gives all computers a VPN tunnel that is always up outside
	// the office (ADR 0018). It requires admin.crt and admin.key.
	VPN *VPNConfig `json:"vpn,omitempty"`
	// CCCP is the CCCP server the computers send their audit reports
	// to, if it exists (ADR 0017).
	CCCP *clientapi.CCCP `json:"cccp,omitempty"`
	// CCCPTool is the audit tool, default /cccp/wincompliance-tool.zip.
	CCCPTool string `json:"cccpTool,omitempty"`
	// Chat is the company chat: the chat program is installed and set up
	// for it on all computers.
	Chat *clientapi.Chat `json:"chat,omitempty"`
	// RemoveChatProgram takes the chat program off all computers instead
	// (ADR 0042). The shortcuts to the chat stay.
	RemoveChatProgram bool `json:"removeChatProgram,omitempty"`
}

// Service is client management.
var Service = svc.Service{
	Name:        "klient",
	Description: "client management for the Windows, Mac and Linux computers",
	Run:         run,
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if cfg.URL == "" || cfg.IP == "" || cfg.Token == "" {
		return errors.New("url, ip and token are required")
	}
	if cfg.AdminPort == 0 {
		cfg.AdminPort = 7444
	}
	if cfg.BuiltinDir == "" {
		cfg.BuiltinDir = "/windows"
	}
	if cfg.UnixDir == "" {
		cfg.UnixDir = "/klienter"
	}
	if cfg.CCCPTool == "" {
		cfg.CCCPTool = "/cccp/" + CCCPToolFile
	}
	if err := Validate(cfg.Policy); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	read := func(name string) []byte { b, _ := env.File(name); return b }
	cert, err := tls.X509KeyPair(read("tls.crt"), read("tls.key"))
	if err != nil {
		return fmt.Errorf("tls.crt/tls.key: %w", err)
	}
	companyCA := read("foretags-ca.crt")
	companyPool, adminPool := x509.NewCertPool(), x509.NewCertPool()
	if !companyPool.AppendCertsFromPEM(companyCA) || !adminPool.AppendCertsFromPEM(read("admin-ca.crt")) {
		return errors.New("foretags-ca.crt or admin-ca.crt is missing")
	}
	ca, err := pki.LoadOrCreateCA(filepath.Join(env.DataDir, "agent-ca"), "Klientagenter")
	if err != nil {
		return err
	}
	store, err := OpenStore(filepath.Join(env.DataDir, "klienter.json"), cfg.Policy)
	if err != nil {
		return err
	}
	srv := &Server{Store: store, CA: ca, BaseURL: cfg.URL, Token: cfg.Token, CompanyCA: companyCA, IP: cfg.IP,
		BuiltinDir: cfg.BuiltinDir, UnixDir: cfg.UnixDir, PackageDir: filepath.Join(env.DataDir, "paket"), Socd: cfg.Socd,
		CCCP: cfg.CCCP, CCCPTool: cfg.CCCPTool, Chat: cfg.Chat, RemoveChatProgram: cfg.RemoveChatProgram, Log: env.Log}
	adminClient := func() (*http.Client, error) {
		adminCert, err := tls.X509KeyPair(read("admin.crt"), read("admin.key"))
		if err != nil {
			return nil, fmt.Errorf("admin.crt/admin.key: %w", err)
		}
		return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{adminCert}, RootCAs: companyPool, MinVersion: tls.VersionTLS12}}}, nil
	}
	if cfg.PKI != "" && cfg.Socd != nil {
		hc, err := adminClient()
		if err != nil {
			return err
		}
		srv.SignSocd = PKISigner(hc, cfg.PKI)
	}
	if cfg.VPN != nil {
		hc, err := adminClient()
		if err != nil {
			return err
		}
		srv.VPN, srv.VPNDomain = &VPNClient{API: cfg.VPN.API, Client: hc}, cfg.VPN.Domain
	}

	servers := []*http.Server{
		{Addr: net.JoinHostPort(cfg.IP, "80"), Handler: srv.PublicHandler(), ReadHeaderTimeout: 10 * time.Second},
		{Addr: net.JoinHostPort(cfg.IP, "443"), Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: ca.Pool(), ClientAuth: tls.VerifyClientCertIfGiven, MinVersion: tls.VersionTLS12}},
		{Addr: net.JoinHostPort(cfg.IP, fmt.Sprint(cfg.AdminPort)), Handler: srv.AdminHandler(), ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: adminPool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}},
	}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func() {
			if s.TLSConfig != nil {
				errc <- s.ListenAndServeTLS("", "")
			} else {
				errc <- s.ListenAndServe()
			}
		}()
	}
	env.Log.Info("listening", "url", cfg.URL, "ip", cfg.IP, "admin", cfg.AdminPort, "socd", cfg.Socd != nil, "cccp", cfg.CCCP != nil, "vpn", cfg.VPN != nil)
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-errc:
	}
	for _, s := range servers {
		_ = s.Close()
	}
	return err
}
