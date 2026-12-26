// Package klientagent is the client agent (ec-klient) that runs as a service on
// the company's Windows, Mac and Linux computers: it registers with
// client management, checks in and configures the computer according to the answer (see ADR
// 0008 and ADR 0015). The system-dependent parts are behind System, so that the logic
// can be tested on Linux.
package clientagent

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
	"sync/atomic"
	"time"

	"github.com/clbi/emergencycompany/internal/cccpscan"
	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/pki"
)

// System is what the agent needs from the operating system.
type System interface {
	// Report fills in the computer's name, operating system, domain and addresses.
	Report() clientapi.Report
	// SetRegistry sets a value under HKLM, if it differs.
	SetRegistry(v clientapi.RegistryValue) error
	// KeyExists says whether a key under HKLM exists.
	KeyExists(key string) bool
	// Install runs an installer (.msi or .exe) and waits.
	Install(ctx context.Context, file string, args []string) error
	// SocdInstalled says whether the socd agent is installed.
	SocdInstalled() bool
	// InstallSocd installs the socd agent with the certificates in dir.
	InstallSocd(ctx context.Context, exe, dir string, s clientapi.Socd) error
}

// RebootChecker says whether the computer is waiting for a restart after updates
// (ADR 0021).
type RebootChecker interface {
	RebootRequired(ctx context.Context) bool
}

// Configurer is what the systems have beyond System: shortcuts on Windows and
// Mac, and on Mac and Linux the company CA, updates, Wi-Fi, shares and
// bookmarks (ADR 0015). It gives one error per thing that failed.
type Configurer interface {
	Configure(ctx context.Context, in clientapi.Instructions) []error
}

// Config is saved in the agent's directory by install.
type Config struct {
	Server string `json:"server"`
	Token  string `json:"token,omitempty"`
}

// Agent is the client agent.
type Agent struct {
	Dir     string
	Sys     System
	Log     *slog.Logger
	Version string
	// RootCAs is the company CA; nil means the system's.
	RootCAs *x509.CertPool
	// Tunnel is the computer's VPN tunnel (ADR 0018), or nil.
	Tunnel Tunnel
	// Now, Addrs and Probe replace the clock, the computer's addresses and the query
	// to client management at the office, for tests.
	Now   func() time.Time
	Addrs func() []netip.Addr
	Probe func(ctx context.Context, addr, name string) error
	// Exe is the agent's program, which is replaced when client management has a new
	// version (ADR 0021). Empty means that the agent does not update itself.
	Exe string

	cfg            Config
	client         *http.Client
	cccp           *cccpscan.Runner
	errors         []string
	packageResults []clientapi.PackageResult
	removalResults []clientapi.RemovalResult
	// bitlockerStatus is the system disk's encryption at the last check-in.
	bitlockerStatus string
	// appsBusy is set while programs are installed in the background, and
	// appsMu guards the file with their state.
	appsBusy atomic.Bool
	appsMu   sync.Mutex
	appsWG   sync.WaitGroup
	vpnOnce  sync.Once
	vpnSt    *vpnState
}

// Files in the agent's directory.
const (
	ConfigFile = "agent.json"
	keyFile    = "agent.key"
	certFile   = "agent.crt"
	// CAFile is the company CA, which install saves and the agent trusts.
	CAFile = "foretags-ca.crt"
)

// SaveConfig writes the configuration, as install does.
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
		return fmt.Errorf("the agent is not installed: %w", err)
	}
	return json.Unmarshal(b, &a.cfg)
}

func (a *Agent) url(p string) string { return strings.TrimRight(a.cfg.Server, "/") + p }

// rootCAs is RootCAs, or the system's CAs and the company CA from install.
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

// enrolled gives the client certificate, or registers the agent first.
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
	var resp clientapi.EnrollResponse
	if err := a.post(ctx, a.httpClient(nil), "/v1/enroll", clientapi.EnrollRequest{Token: a.cfg.Token, Hostname: rep.Hostname, CSR: csr}, &resp); err != nil {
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
	// The token is no longer needed.
	a.cfg.Token = ""
	if err := SaveConfig(a.Dir, a.cfg); err != nil {
		return err
	}
	a.log().Info("registered with client management", "id", resp.ID)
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

// Checkin checks in once and configures the computer. It gives the time to
// the next check-in.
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
		rep.CCCP = &clientapi.CCCPStatus{LastScan: st.LastScan, OK: st.OK, Error: st.Error}
	}
	rep.Packages = a.packageResults
	rep.Apps = a.appResults()
	rep.Removals = a.removalResults
	rep.PackageUpgrade = true
	rep.Errors = a.errors
	rep.Hardening = a.lastHardening()
	rep.LocalAdmin = a.secretsState().AdminName
	rep.BitLocker = a.bitlockerStatus
	rep.VPN = a.vpnReport()
	if r, ok := a.Sys.(RebootChecker); ok {
		rep.RebootRequired = r.RebootRequired(ctx)
	}
	var in clientapi.Instructions
	if err := a.post(ctx, a.client, "/v1/checkin", rep, &in); err != nil {
		return 0, fmt.Errorf("incheckning: %w", err)
	}
	a.errors = nil
	// A new agent restarts the service, which would stop winget halfway.
	if !a.appsBusy.Load() && a.selfUpdate(ctx, in.Agent) {
		return 0, ErrUpdated
	}
	a.apply(ctx, in)
	next := time.Duration(in.CheckinSeconds) * time.Second
	if next < time.Minute {
		next = 5 * time.Minute
	}
	return next, nil
}

func (a *Agent) apply(ctx context.Context, in clientapi.Instructions) {
	for _, v := range in.Registry {
		if err := a.Sys.SetRegistry(v); err != nil {
			a.fail("register %s\\%s: %v", v.Key, v.Name, err)
		}
	}
	a.removePrograms(ctx, in.Remove)
	var results []clientapi.PackageResult
	installed := a.installedPackages()
	changed := false
	for _, p := range in.Packages {
		res := clientapi.PackageResult{Name: p.Name, Installed: a.detect(p)}
		// A package that is to be kept updated is reinstalled when the file
		// is replaced. If it already existed when the agent first saw it, it is assumed
		// to be that version.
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
					res.Error = "installed, but not visible"
				} else if p.Upgrade {
					installed[p.Name], changed = strings.ToLower(p.SHA256), true
				}
				if upgrade {
					a.log().Info("package updated", "package", p.Name)
				} else {
					a.log().Info("package installed", "package", p.Name)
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
	a.applyApps(ctx, in.Apps)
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
			a.log().Info("socd agent installed", "server", in.Socd.Server, "sha256", in.Socd.AgentSHA256)
		}
	}
	a.saveInstalled(inst)
}

// packagesFile remembers the SHA-256 of the file each updated package was last
// installed from.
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

func (a *Agent) detect(p clientapi.Package) bool {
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

// download fetches a file with the agent's certificate and checks the SHA-256.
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
		return fmt.Errorf("download: %s", resp.Status)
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
		return fmt.Errorf("wrong SHA-256 %s", got)
	}
	return nil
}

func (a *Agent) installPackage(ctx context.Context, p clientapi.Package) error {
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

func (a *Agent) installSocd(ctx context.Context, s clientapi.Socd) error {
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
	var cr clientapi.SocdCertResponse
	if err := a.post(ctx, a.client, "/v1/socd-cert", clientapi.SocdCertRequest{CSR: csr}, &cr); err != nil {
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

// cccpRunner is the computer's CCCP audit (ADR 0017).
func (a *Agent) cccpRunner() *cccpscan.Runner {
	if a.cccp == nil {
		a.cccp = &cccpscan.Runner{StateDir: filepath.Join(a.Dir, "cccp"), Log: a.log()}
	}
	return a.cccp
}

// applyCCCP fetches the audit tool if it has changed and says where
// the reports are to be sent. The first scan starts at once.
func (a *Agent) applyCCCP(ctx context.Context, c clientapi.CCCP, caPEM string) error {
	r := a.cccpRunner()
	if c.ToolURL == "" || c.ToolSHA256 == "" {
		return errors.New("the audit tool is missing from the instructions")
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
	// On Windows the company CA is in the computer's certificate store since
	// the installation; on Mac and Linux curl gets it directly.
	return r.Configure(cccpscan.Settings{Server: c.Server, Token: c.Token, CA: caPEM})
}

// Run checks in until ctx is cancelled. Failed check-ins are retried with
// ever longer pauses, up to five minutes. The CCCP audit runs on the side.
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
			a.log().Warn("the check-in failed", "error", err)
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
