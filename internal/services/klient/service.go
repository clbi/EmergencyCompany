// Package klient är klienthanteringen: den tar emot klientagenterna på
// företagets Windows-, Mac- och Linux-datorer och ger dem policyer,
// uppdateringsinställningar, program, Wi-Fi, utdelningar och certifikat för
// socd (se ADR 0008 och ADR 0015).
package klient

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

	"github.com/clbi/emergencycompany/internal/klientapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/svc"
)

// Config är tjänstens konfiguration. I /etc/ec finns också tls.crt och
// tls.key (från företagets PKI), foretags-ca.crt, admin-ca.crt (dirigentens
// CA) samt admin.crt och admin.key (klientcertifikat från dirigentens CA,
// för företagets PKI).
type Config struct {
	// URL är klienthanteringens adress, till exempel https://klient.exempel.se.
	URL string `json:"url"`
	// IP är adressen tjänsten lyssnar på (80, 443 och AdminPort).
	IP string `json:"ip"`
	// AdminPort är dirigentens API, standard 7444 (värdagenten har 7443 på alla adresser).
	AdminPort int `json:"adminPort,omitempty"`
	// Token är installationstoken i setup.ps1.
	Token string `json:"token"`
	// PKI är företagets PKI, till exempel https://pki.exempel.se.
	PKI string `json:"pki,omitempty"`
	// Socd är var datorerna skickar sina loggar, om socd finns.
	Socd *klientapi.Socd `json:"socd,omitempty"`
	// Policy gäller tills dirigenten sätter en annan via API:t.
	Policy klientapi.Policy `json:"policy"`
	// BuiltinDir har ec-klient.exe och socd-agent.exe, standard /windows.
	BuiltinDir string `json:"builtinDir,omitempty"`
	// UnixDir har agenterna för Mac och Linux, standard /klienter.
	UnixDir string `json:"unixDir,omitempty"`
	// VPN ger alla datorer en VPN-tunnel som alltid är uppe utanför
	// kontoret (ADR 0018). Den kräver admin.crt och admin.key.
	VPN *VPNConfig `json:"vpn,omitempty"`
	// CCCP är CCCP-servern som datorerna skickar sina granskningsrapporter
	// till, om den finns (ADR 0017).
	CCCP *klientapi.CCCP `json:"cccp,omitempty"`
	// CCCPTool är granskningsverktyget, standard /cccp/wincompliance-tool.zip.
	CCCPTool string `json:"cccpTool,omitempty"`
	// Chat är företagets chatt: chattprogrammet installeras och ställs in
	// för den på alla datorer.
	Chat *klientapi.Chat `json:"chat,omitempty"`
}

// Service är klienthanteringen.
var Service = svc.Service{
	Name:        "klient",
	Description: "klienthantering för Windows-, Mac- och Linux-datorerna",
	Run:         run,
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if cfg.URL == "" || cfg.IP == "" || cfg.Token == "" {
		return errors.New("url, ip och token krävs")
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
		return errors.New("foretags-ca.crt eller admin-ca.crt saknas")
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
		CCCP: cfg.CCCP, CCCPTool: cfg.CCCPTool, Chat: cfg.Chat, Log: env.Log}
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
