// Package cccpscan låter en maskin granska sig själv med CCCP
// (ComplianceCheckerCrossPlatform, github.com/clbi/ComplianceCheckerCrossPlatform-CCCP)
// och skicka rapporten och en SBOM till företagets CCCP-server (ADR 0017).
//
// Verktyget är skript (PowerShell på Windows, sh och awk på Mac och Linux)
// som levereras som en zip-fil. Runner packar upp det, kör en skanning direkt
// när den fått sina inställningar och sedan en gång per dygn. Dirigenten,
// värdagenten och klientagenten använder samma kod.
package cccpscan

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Settings är var rapporterna ska skickas.
type Settings struct {
	// Server är CCCP-serverns adress, till exempel https://cccp.exempel.se.
	Server string `json:"server"`
	// Token är serverns registreringstoken. Den används första gången;
	// sedan har maskinen en egen nyckel i nyckelfilen.
	Token string `json:"token"`
	// CA är företagets CA (PEM). Tom betyder att systemets CA-lager räcker.
	CA string `json:"ca,omitempty"`
	// Address är serverns IP-adress, för maskiner vars DNS inte känner till
	// serverns namn (dirigenten och värdarna). Den skrivs i Runner.HostsFile.
	Address string `json:"address,omitempty"`
}

// Validate kontrollerar inställningarna.
func (s Settings) Validate() error {
	u, err := url.Parse(s.Server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("CCCP-servern måste vara en https-adress, fick %q", s.Server)
	}
	if len(s.Token) < 24 {
		return errors.New("registreringstoken måste vara minst 24 tecken")
	}
	if s.Address != "" {
		if _, err := netip.ParseAddr(s.Address); err != nil {
			return fmt.Errorf("ogiltig adress %q", s.Address)
		}
	}
	return nil
}

// Status är senaste skanningen.
type Status struct {
	Server   string    `json:"server,omitempty"`
	LastScan time.Time `json:"lastScan,omitzero"`
	// OK säger att rapporten kom fram till servern.
	OK bool `json:"ok"`
	// Error är felet om skanningen eller uppladdningen misslyckades.
	Error string `json:"error,omitempty"`
}

// Utfall av en skanning, från verktygets slutkoder: 0 inga fel, 1 kontroller
// som inte uppfylls (en lyckad skanning), 2 uppladdningen misslyckades.
const (
	exitFindings     = 1
	exitUploadFailed = 2
)

// Runner kör skanningarna.
type Runner struct {
	// StateDir har inställningar, nyckelfil, uppackat verktyg och rapporter.
	StateDir string
	// Interval är tiden mellan skanningar, standard ett dygn.
	Interval time.Duration
	// Timeout är längsta tid för en skanning, standard en timme.
	Timeout time.Duration
	Log     *slog.Logger
	// HostsFile är /etc/hosts på maskiner där Settings.Address ska användas
	// för serverns namn. Tom lämnar namnuppslagningen orörd.
	HostsFile string
	// Command skriver över hur verktyget startas, för tester.
	Command func(ctx context.Context, toolDir string, args []string) *exec.Cmd

	mu     sync.Mutex
	kick   chan struct{}
	status Status
}

const (
	settingsFile = "settings.json"
	statusFile   = "status.json"
	toolDir      = "tool"
	toolSumFile  = "tool.sha256"
)

func (r *Runner) log() *slog.Logger {
	if r.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return r.Log
}

func (r *Runner) init() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.kick == nil {
		r.kick = make(chan struct{}, 1)
	}
}

// InstallTool packar upp verktyget ur zip-filen om den ändrats sedan sist.
// Den översta katalogen i arkivet tas bort om allt ligger under den (som i
// GitHubs arkiv).
func (r *Runner) InstallTool(zipPath string) error {
	sum, err := fileSHA256(zipPath)
	if err != nil {
		return fmt.Errorf("CCCP-verktyget: %w", err)
	}
	if old, err := os.ReadFile(filepath.Join(r.StateDir, toolSumFile)); err == nil && strings.TrimSpace(string(old)) == sum {
		if _, err := os.Stat(filepath.Join(r.StateDir, toolDir)); err == nil {
			return nil
		}
	}
	if err := os.MkdirAll(r.StateDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(r.StateDir, "tool-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if err := unzip(zipPath, tmp); err != nil {
		return fmt.Errorf("packa upp CCCP-verktyget: %w", err)
	}
	dst := filepath.Join(r.StateDir, toolDir)
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(r.StateDir, toolSumFile), []byte(sum+"\n"), 0o600); err != nil {
		return err
	}
	r.log().Info("CCCP-verktyget uppackat", "sha256", sum)
	return nil
}

// ToolSHA256 är kontrollsumman för det uppackade verktyget, eller tom.
func (r *Runner) ToolSHA256() string {
	b, _ := os.ReadFile(filepath.Join(r.StateDir, toolSumFile))
	return strings.TrimSpace(string(b))
}

// Configure sparar inställningarna och startar en skanning om de ändrats.
func (r *Runner) Configure(s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	r.init()
	if err := os.MkdirAll(r.StateDir, 0o700); err != nil {
		return err
	}
	old, _ := r.settings()
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(r.StateDir, settingsFile), b); err != nil {
		return err
	}
	if s.CA != "" {
		if err := writeFile(filepath.Join(r.StateDir, "ca.crt"), []byte(s.CA)); err != nil {
			return err
		}
	} else {
		_ = os.Remove(filepath.Join(r.StateDir, "ca.crt"))
	}
	if r.HostsFile != "" && s.Address != "" {
		u, _ := url.Parse(s.Server)
		if err := SetHostsEntry(r.HostsFile, u.Hostname(), s.Address); err != nil {
			return fmt.Errorf("%s: %w", r.HostsFile, err)
		}
	}
	if old != s {
		r.Kick()
	}
	return nil
}

// hostsMarker märker raden som Runner lägger i hosts-filen.
const hostsMarker = "# emergencycompany cccp"

// SetHostsEntry lägger "addr name" i hosts-filen och ersätter en tidigare
// rad från Runner.
func SetHostsEntry(file, name, addr string) error {
	b, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var out []string
	if len(b) == 0 {
		b = nil
	}
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if len(b) == 0 {
			break
		}
		if !strings.HasSuffix(l, hostsMarker) {
			out = append(out, l)
		}
	}
	out = append(out, addr+" "+name+" "+hostsMarker)
	return os.WriteFile(file, []byte(strings.Join(out, "\n")+"\n"), 0o644)
}

// Kick startar en skanning så snart som möjligt.
func (r *Runner) Kick() {
	r.init()
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// Configured säger om inställningar finns.
func (r *Runner) Configured() bool {
	_, err := r.settings()
	return err == nil
}

func (r *Runner) settings() (Settings, error) {
	var s Settings
	b, err := os.ReadFile(filepath.Join(r.StateDir, settingsFile))
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(b, &s)
	return s, err
}

// Status ger senaste skanningen.
func (r *Runner) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status.LastScan.IsZero() {
		if b, err := os.ReadFile(filepath.Join(r.StateDir, statusFile)); err == nil {
			_ = json.Unmarshal(b, &r.status)
		}
	}
	return r.status
}

func (r *Runner) interval() time.Duration {
	if r.Interval > 0 {
		return r.Interval
	}
	return 24 * time.Hour
}

// Run skannar när inställningar finns och senaste skanningen är äldre än
// intervallet, eller direkt efter Kick. Ett misslyckat försök görs om efter
// en timme (eller intervallet, om det är kortare).
func (r *Runner) Run(ctx context.Context) {
	r.init()
	for {
		wait := time.Hour
		if r.Configured() {
			st := r.Status()
			next := st.LastScan.Add(r.interval())
			if !st.OK && !st.LastScan.IsZero() {
				next = st.LastScan.Add(min(time.Hour, r.interval()))
			}
			if !time.Now().Before(next) {
				r.Scan(ctx)
				continue
			}
			wait = time.Until(next)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-r.kick:
			t.Stop()
			if r.Configured() {
				r.Scan(ctx)
			}
		case <-t.C:
		}
	}
}

// Scan kör en skanning nu och skickar rapporten och SBOM:en till servern.
func (r *Runner) Scan(ctx context.Context) Status {
	s, err := r.settings()
	st := Status{Server: s.Server, LastScan: time.Now().UTC()}
	if err == nil {
		err = r.scan(ctx, s)
	}
	if err != nil {
		st.Error = err.Error()
		r.log().Warn("CCCP-skanningen misslyckades", "server", s.Server, "fel", err)
	} else {
		st.OK = true
		r.log().Info("CCCP-rapporten skickad", "server", s.Server)
	}
	r.mu.Lock()
	r.status = st
	r.mu.Unlock()
	if b, err := json.Marshal(st); err == nil {
		_ = writeFile(filepath.Join(r.StateDir, statusFile), b)
	}
	return st
}

func (r *Runner) scan(ctx context.Context, s Settings) error {
	tool := filepath.Join(r.StateDir, toolDir)
	if _, err := os.Stat(tool); err != nil {
		return errors.New("CCCP-verktyget är inte installerat")
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = time.Hour
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	reports := filepath.Join(r.StateDir, "reports")
	if err := os.MkdirAll(reports, 0o700); err != nil {
		return err
	}
	args := []string{"scan", "--server", s.Server, "--sbom", "--format", "json", "--output", reports, "--quiet", "--no-color"}
	cmdf := r.Command
	if cmdf == nil {
		cmdf = Command
	}
	cmd := cmdf(ctx, tool, args)
	cmd.Dir = tool
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	cmd.Env = append(cmd.Env,
		"WINCOMPLIANCE_ENROLLMENT_TOKEN="+s.Token,
		"WINCOMPLIANCE_KEY_FILE="+filepath.Join(r.StateDir, "server-keys"),
	)
	if s.CA != "" {
		// curl (Mac och Linux) litar då på företagets CA. På Windows ligger
		// CA:n i datorns certifikatlager sedan anslutningen.
		cmd.Env = append(cmd.Env, "CURL_CA_BUNDLE="+filepath.Join(r.StateDir, "ca.crt"))
	}
	out, err := cmd.CombinedOutput()
	pruneReports(reports, 10)
	var ee *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ee) && ee.ExitCode() == exitFindings:
		return nil
	case errors.As(err, &ee) && ee.ExitCode() == exitUploadFailed:
		return fmt.Errorf("rapporten kom inte fram till %s: %s", s.Server, lastLines(out, 3))
	case ctx.Err() != nil:
		return fmt.Errorf("skanningen tog för lång tid: %w", ctx.Err())
	default:
		return fmt.Errorf("skanningen misslyckades (%v): %s", err, lastLines(out, 3))
	}
}

// Command startar verktyget: Windows PowerShell på Windows, annars sh.
func Command(ctx context.Context, tool string, args []string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		return exec.CommandContext(ctx, ps, append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
			"-File", filepath.Join(tool, "wincompliance.ps1")}, args...)...)
	}
	return exec.CommandContext(ctx, "/bin/sh", append([]string{filepath.Join(tool, "unix", "wincompliance.sh")}, args...)...)
}

// pruneReports behåller de keep senaste filerna.
func pruneReports(dir string, keep int) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type f struct {
		name string
		mod  time.Time
	}
	var fs []f
	for _, e := range es {
		if i, err := e.Info(); err == nil && !e.IsDir() {
			fs = append(fs, f{e.Name(), i.ModTime()})
		}
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].mod.After(fs[j].mod) })
	for i := keep; i < len(fs); i++ {
		_ = os.Remove(filepath.Join(dir, fs[i].name))
	}
}

func lastLines(b []byte, n int) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.TrimSpace(strings.Join(lines, " "))
}

func writeFile(p string, b []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// unzip packar upp src i dst och tar bort en gemensam översta katalog.
func unzip(src, dst string) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	prefix := commonTop(zr.File)
	for _, f := range zr.File {
		name := strings.TrimPrefix(f.Name, prefix)
		if name == "" || strings.HasSuffix(name, "/") {
			continue
		}
		clean := path.Clean(name)
		if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, `\`) {
			return fmt.Errorf("ogiltigt namn i arkivet: %q", f.Name)
		}
		if !f.Mode().IsRegular() {
			continue // länkar och annat behövs inte
		}
		p := filepath.Join(dst, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := extract(f, p); err != nil {
			return err
		}
	}
	return nil
}

func extract(f *zip.File, p string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	mode := os.FileMode(0o644)
	if f.Mode()&0o111 != 0 {
		mode = 0o755
	}
	w, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, io.LimitReader(rc, 64<<20)); err != nil {
		_ = w.Close()
		return err
	}
	return w.Close()
}

// commonTop är "katalog/" om alla filer ligger under samma översta katalog.
func commonTop(files []*zip.File) string {
	top := ""
	for _, f := range files {
		i := strings.Index(f.Name, "/")
		if i < 0 {
			return ""
		}
		if top == "" {
			top = f.Name[:i+1]
		} else if f.Name[:i+1] != top {
			return ""
		}
	}
	return top
}

// DefaultToolZip är CCCP-verktyget på USB-imagen.
const DefaultToolZip = "/usr/lib/emergencycompany/cccp/wincompliance-tool.zip"

// StartLocal startar skanningen på dirigenten eller en värd: verktyget packas
// upp från toolZip, serverns namn läggs i /etc/hosts och skanningarna körs i
// bakgrunden tills ctx avslutas. Utan verktyget (utanför USB-imagen, till
// exempel i demona) sparas bara inställningarna och inget skannas.
func StartLocal(ctx context.Context, stateDir, toolZip string, log *slog.Logger) *Runner {
	r := &Runner{StateDir: stateDir, Log: log}
	if _, err := os.Stat(toolZip); err != nil {
		r.log().Info("CCCP-verktyget saknas, maskinen granskar inte sig själv", "verktyg", toolZip)
		return r
	}
	if err := r.InstallTool(toolZip); err != nil {
		r.log().Warn("CCCP-verktyget kunde inte packas upp", "fel", err)
		return r
	}
	r.HostsFile = "/etc/hosts"
	go r.Run(ctx)
	return r
}
