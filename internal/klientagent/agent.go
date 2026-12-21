// Package klientagent är klientagenten (ec-klient) som körs som tjänst på
// företagets Windows-, Mac- och Linux-datorer: den registrerar sig hos
// klienthanteringen, checkar in och ställer in datorn enligt svaret (se ADR
// 0008 och ADR 0015). Det systemberoende ligger bakom System, så att logiken
// kan testas på Linux.
package klientagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/cccpscan"
	"github.com/clbi/emergencycompany/internal/klientapi"
	"github.com/clbi/emergencycompany/internal/pki"
)

// System är det agenten behöver från operativsystemet.
type System interface {
	// Report fyller i datorns namn, operativsystem, domän och adresser.
	Report() klientapi.Report
	// SetRegistry sätter ett värde under HKLM, om det skiljer sig.
	SetRegistry(v klientapi.RegistryValue) error
	// KeyExists säger om en nyckel under HKLM finns.
	KeyExists(key string) bool
	// Install kör ett installationsprogram (.msi eller .exe) och väntar.
	Install(ctx context.Context, file string, args []string) error
	// SocdInstalled säger om socd-agenten är installerad.
	SocdInstalled() bool
	// InstallSocd installerar socd-agenten med certifikaten i dir.
	InstallSocd(ctx context.Context, exe, dir string, s klientapi.Socd) error
}

// RebootChecker säger om datorn väntar på omstart efter uppdateringar
// (ADR 0021).
type RebootChecker interface {
	RebootRequired(ctx context.Context) bool
}

// Configurer är det Mac och Linux har utöver System: företagets CA,
// uppdateringar, Wi-Fi, utdelningar och bokmärken (ADR 0015). Den ger ett
// fel per sak som inte gick.
type Configurer interface {
	Configure(ctx context.Context, in klientapi.Instructions) []error
}

// Config sparas i agentens katalog av install.
type Config struct {
	Server string `json:"server"`
	Token  string `json:"token,omitempty"`
}

// Agent är klientagenten.
type Agent struct {
	Dir     string
	Sys     System
	Log     *slog.Logger
	Version string
	// RootCAs är företagets CA; nil betyder systemets.
	RootCAs *x509.CertPool
	// Tunnel är datorns VPN-tunnel (ADR 0018), eller nil.
	Tunnel Tunnel
	// Now, Addrs och Probe ersätter klockan, datorns adresser och frågan
	// till klienthanteringen på kontoret, för tester.
	Now   func() time.Time
	Addrs func() []netip.Addr
	Probe func(ctx context.Context, addr, name string) error
	// Exe är agentens program, som byts ut när klienthanteringen har en ny
	// version (ADR 0021). Tom betyder att agenten inte uppdaterar sig själv.
	Exe string

	cfg            Config
	client         *http.Client
	cccp           *cccpscan.Runner
	errors         []string
	packageResults []klientapi.PackageResult
	// bitlockerStatus är systemdiskens kryptering vid senaste incheckningen.
	bitlockerStatus string
	vpnOnce         sync.Once
	vpnSt           *vpnState
}

// Fil i agentens katalog.
const (
	ConfigFile = "agent.json"
	keyFile    = "agent.key"
	certFile   = "agent.crt"
	// CAFile är företagets CA, som install sparar och agenten litar på.
	CAFile = "foretags-ca.crt"
)

// SaveConfig skriver konfigurationen, som install gör.
func SaveConfig(dir string, c Config) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(filepath.Join(dir, ConfigFile), b, 0o600)
}

func (a *Agent) load() error {
	b, err := os.ReadFile(filepath.Join(a.Dir, ConfigFile))
	if err != nil {
		return fmt.Errorf("agenten är inte installerad: %w", err)
	}
	return json.Unmarshal(b, &a.cfg)
}

func (a *Agent) url(p string) string { return strings.TrimRight(a.cfg.Server, "/") + p }

// rootCAs är RootCAs, eller systemets CA:er och företagets CA från install.
func (a *Agent) rootCAs() *x509.CertPool {
	if a.RootCAs != nil {
		return a.RootCAs
	}
	b, err := os.ReadFile(filepath.Join(a.Dir, CAFile))
	if err != nil {
		return nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil
	}
	return pool
}

func (a *Agent) httpClient(cert *tls.Certificate) *http.Client {
	tc := &tls.Config{RootCAs: a.rootCAs(), MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment}}
}

// enrolled ger klientcertifikatet, eller registrerar agenten först.
func (a *Agent) enrolled(ctx context.Context) error {
	if a.client != nil {
		return nil
	}
	if c, err := tls.LoadX509KeyPair(filepath.Join(a.Dir, certFile), filepath.Join(a.Dir, keyFile)); err == nil {
		a.client = a.httpClient(&c)
		return nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	rep := a.Sys.Report()
	csr, err := csrPEM(key, rep.Hostname)
	if err != nil {
		return err
	}
	var resp klientapi.EnrollResponse
	if err := a.post(ctx, a.httpClient(nil), "/v1/enroll", klientapi.EnrollRequest{Token: a.cfg.Token, Hostname: rep.Hostname, CSR: csr}, &resp); err != nil {
		return fmt.Errorf("registrering: %w", err)
	}
	kb, err := pki.EncodeKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(a.Dir, keyFile), kb, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(a.Dir, certFile), []byte(resp.Certificate), 0o600); err != nil {
		return err
	}
	// Token behövs inte längre.
	a.cfg.Token = ""
	if err := SaveConfig(a.Dir, a.cfg); err != nil {
		return err
	}
	a.log().Info("registrerad hos klienthanteringen", "id", resp.ID)
	c, err := tls.X509KeyPair([]byte(resp.Certificate), kb)
	if err != nil {
		return err
	}
	a.client = a.httpClient(&c)
	return nil
}

func csrPEM(key *ecdsa.PrivateKey, cn string) (string, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkixName(cn)}, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

func (a *Agent) log() *slog.Logger {
	if a.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return a.Log
}

func (a *Agent) post(ctx context.Context, c *http.Client, path string, in, out any) error {
	b, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.url(path), bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (a *Agent) fail(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	a.log().Warn(msg)
	if len(a.errors) < 20 {
		a.errors = append(a.errors, msg)
	}
}

// Checkin checkar in en gång och ställer in datorn. Den ger tiden till
// nästa incheckning.
func (a *Agent) Checkin(ctx context.Context) (time.Duration, error) {
	if a.cfg.Server == "" {
		if err := a.load(); err != nil {
			return 0, err
		}
	}
	if err := a.enrolled(ctx); err != nil {
		return 0, err
	}
	rep := a.Sys.Report()
	if rep.Platform == "" {
		rep.Platform = runtime.GOOS
	}
	if rep.Arch == "" {
		rep.Arch = runtime.GOARCH
	}
	rep.AgentVersion = a.Version
	rep.Socd = a.Sys.SocdInstalled()
	if r := a.cccpRunner(); r.Configured() {
		st := r.Status()
		rep.CCCP = &klientapi.CCCPStatus{LastScan: st.LastScan, OK: st.OK, Error: st.Error}
	}
	rep.Packages = a.packageResults
	rep.PackageUpgrade = true
	rep.Errors = a.errors
	rep.Hardening = a.lastHardening()
	rep.LocalAdmin = a.secretsState().AdminName
	rep.BitLocker = a.bitlockerStatus
	rep.VPN = a.vpnReport()
	if r, ok := a.Sys.(RebootChecker); ok {
		rep.RebootRequired = r.RebootRequired(ctx)
	}
	var in klientapi.Instructions
	if err := a.post(ctx, a.client, "/v1/checkin", rep, &in); err != nil {
		return 0, fmt.Errorf("incheckning: %w", err)
	}
	a.errors = nil
	if a.selfUpdate(ctx, in.Agent) {
		return 0, ErrUpdated
	}
	a.apply(ctx, in)
	next := time.Duration(in.CheckinSeconds) * time.Second
	if next < time.Minute {
		next = 5 * time.Minute
	}
	return next, nil
}

func (a *Agent) apply(ctx context.Context, in klientapi.Instructions) {
	for _, v := range in.Registry {
		if err := a.Sys.SetRegistry(v); err != nil {
			a.fail("register %s\\%s: %v", v.Key, v.Name, err)
		}
	}
	var results []klientapi.PackageResult
	installed := a.installedPackages()
	changed := false
	for _, p := range in.Packages {
		res := klientapi.PackageResult{Name: p.Name, Installed: a.detect(p)}
		// Ett paket som ska hållas uppdaterat installeras om när filen
		// byts ut. Fanns det redan när agenten först såg det antas det
		// vara den versionen.
		upgrade := false
		if res.Installed && p.Upgrade {
			switch prev := installed[p.Name]; {
			case prev == "":
				installed[p.Name], changed = strings.ToLower(p.SHA256), true
			case !strings.EqualFold(prev, p.SHA256):
				upgrade = true
			}
		}
		if !res.Installed || upgrade {
			if err := a.installPackage(ctx, p); err != nil {
				res.Error = err.Error()
				a.fail("paket %s: %v", p.Name, err)
			} else {
				res.Installed = a.detect(p)
				if !res.Installed {
					res.Error = "installerat, men syns inte"
				} else if p.Upgrade {
					installed[p.Name], changed = strings.ToLower(p.SHA256), true
				}
				if upgrade {
					a.log().Info("paket uppdaterat", "paket", p.Name)
				} else {
					a.log().Info("paket installerat", "paket", p.Name)
				}
			}
		}
		results = append(results, res)
	}
	a.packageResults = results
	if changed {
		if err := a.saveInstalledPackages(installed); err != nil {
			a.fail("spara installerade paket: %v", err)
		}
	}
	if c, ok := a.Sys.(Configurer); ok {
		for _, err := range c.Configure(ctx, in) {
			a.fail("%v", err)
		}
	}
	if in.CCCP != nil {
		if err := a.applyCCCP(ctx, *in.CCCP, in.CA); err != nil {
			a.fail("CCCP: %v", err)
		}
	}
	a.harden(ctx, in.Hardening)
	a.localAdmin(ctx, in.LocalAdmin)
	a.bitLocker(ctx, in.BitLocker)
	a.setVPN(in.VPN)
	inst := a.loadInstalled()
	if in.Socd != nil && needsInstall(a.Sys.SocdInstalled(), &inst.Socd, in.Socd.AgentSHA256) {
		if err := a.installSocd(ctx, *in.Socd); err != nil {
			a.fail("socd-agent: %v", err)
		} else {
			inst.Socd = strings.ToLower(in.Socd.AgentSHA256)
			a.log().Info("socd-agent installerad", "server", in.Socd.Server, "sha256", in.Socd.AgentSHA256)
		}
	}
	a.saveInstalled(inst)
}

// packagesFile minns SHA-256 för filen som varje uppdaterat paket senast
// installerades från.
const packagesFile = "paket.json"

func (a *Agent) installedPackages() map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(filepath.Join(a.Dir, packagesFile)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (a *Agent) saveInstalledPackages(m map[string]string) error {
	b, _ := json.MarshalIndent(m, "", "  ")
	return os.WriteFile(filepath.Join(a.Dir, packagesFile), b, 0o600)
}

func (a *Agent) detect(p klientapi.Package) bool {
	if p.DetectKey != "" && a.Sys.KeyExists(p.DetectKey) {
		return true
	}
	if p.DetectFile != "" {
		if _, err := os.Stat(p.DetectFile); err == nil {
			return true
		}
	}
	return false
}

// download hämtar en fil med agentens certifikat och kontrollerar SHA-256.
func (a *Agent) download(ctx context.Context, url, sum, dst string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("hämta: %s", resp.Status)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, sum) {
		_ = os.Remove(dst)
		return fmt.Errorf("fel SHA-256 %s", got)
	}
	return nil
}

func (a *Agent) installPackage(ctx context.Context, p klientapi.Package) error {
	dir := filepath.Join(a.Dir, "paket")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name := filepath.Base(p.Name)
	if !strings.Contains(name, ".") {
		name += ".exe"
	}
	file := filepath.Join(dir, name)
	if err := a.download(ctx, p.URL, p.SHA256, file); err != nil {
		return err
	}
	defer func() { _ = os.Remove(file) }()
	return a.Sys.Install(ctx, file, p.Args)
}

func (a *Agent) installSocd(ctx context.Context, s klientapi.Socd) error {
	dir := filepath.Join(a.Dir, "socd")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := csrPEM(key, a.Sys.Report().Hostname)
	if err != nil {
		return err
	}
	var cr klientapi.SocdCertResponse
	if err := a.post(ctx, a.client, "/v1/socd-cert", klientapi.SocdCertRequest{CSR: csr}, &cr); err != nil {
		return fmt.Errorf("certifikat: %w", err)
	}
	kb, err := pki.EncodeKey(key)
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{"ca.crt": []byte(cr.CA), "client.crt": []byte(cr.Certificate), "client.key": kb} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	exe := filepath.Join(dir, "socd-agent.exe")
	if name := path.Base(s.AgentURL); !strings.HasSuffix(name, ".exe") && name != "." && name != "/" {
		exe = filepath.Join(dir, name)
	}
	if err := a.download(ctx, s.AgentURL, s.AgentSHA256, exe); err != nil {
		return err
	}
	return a.Sys.InstallSocd(ctx, exe, dir, s)
}

// cccpRunner är datorns CCCP-granskning (ADR 0017).
func (a *Agent) cccpRunner() *cccpscan.Runner {
	if a.cccp == nil {
		a.cccp = &cccpscan.Runner{StateDir: filepath.Join(a.Dir, "cccp"), Log: a.log()}
	}
	return a.cccp
}

// applyCCCP hämtar granskningsverktyget om det ändrats och talar om var
// rapporterna ska skickas. Första skanningen startar direkt.
func (a *Agent) applyCCCP(ctx context.Context, c klientapi.CCCP, caPEM string) error {
	r := a.cccpRunner()
	if c.ToolURL == "" || c.ToolSHA256 == "" {
		return errors.New("granskningsverktyget saknas i instruktionerna")
	}
	if !strings.EqualFold(r.ToolSHA256(), c.ToolSHA256) {
		if err := os.MkdirAll(a.Dir, 0o700); err != nil {
			return err
		}
		zip := filepath.Join(a.Dir, "cccp-verktyg.zip")
		if err := a.download(ctx, c.ToolURL, c.ToolSHA256, zip); err != nil {
			return fmt.Errorf("verktyget: %w", err)
		}
		err := r.InstallTool(zip)
		_ = os.Remove(zip)
		if err != nil {
			return err
		}
	}
	// På Windows ligger företagets CA i datorns certifikatlager sedan
	// installationen; på Mac och Linux får curl den direkt.
	return r.Configure(cccpscan.Settings{Server: c.Server, Token: c.Token, CA: caPEM})
}

// Run checkar in tills ctx avbryts. Misslyckade incheckningar görs om med
// allt längre paus, upp till fem minuter. CCCP-granskningen körs vid sidan om.
func (a *Agent) Run(ctx context.Context) error {
	if a.cfg.Server == "" {
		_ = a.load()
	}
	vctx, stop := context.WithCancel(ctx)
	defer stop()
	go a.runVPN(vctx)
	go a.cccpRunner().Run(ctx)
	wait := 15 * time.Second
	for {
		next, err := a.Checkin(ctx)
		if errors.Is(err, ErrUpdated) {
			return err
		}
		if err != nil {
			a.log().Warn("incheckningen misslyckades", "fel", err)
			next, wait = wait, min(2*wait, 5*time.Minute)
		} else {
			wait = 15 * time.Second
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(next):
		}
	}
}
