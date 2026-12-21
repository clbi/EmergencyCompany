// Package cccpscan lets a machine audit itself with CCCP
// (ComplianceCheckerCrossPlatform, github.com/clbi/ComplianceCheckerCrossPlatform-CCCP)
// and send the report and an SBOM to the company's CCCP server (ADR 0017).
//
// The tool is scripts (PowerShell on Windows, sh and awk on Mac and Linux)
// shipped as a zip file. Runner unpacks it, runs a scan as soon as it has
// its settings and then once a day. The conductor, the host agent and the
// client agent use the same code.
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

// Settings says where the reports are sent.
type Settings struct {
	// Server is the CCCP server's address, for example https://cccp.example.com.
	Server string `json:"server"`
	// Token is the server's enrolment token. It is used the first time;
	// after that the machine has its own key in the key file.
	Token string `json:"token"`
	// CA is the company's CA (PEM). Empty means the system CA store is enough.
	CA string `json:"ca,omitempty"`
	// Address is the server's IP address, for machines whose DNS does not know
	// the server's name (the conductor and the hosts). It is written to Runner.HostsFile.
	Address string `json:"address,omitempty"`
}

// Validate checks the settings.
func (s Settings) Validate() error {
	u, err := url.Parse(s.Server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("the CCCP server must be an https address, got %q", s.Server)
	}
	if len(s.Token) < 24 {
		return errors.New("the registration token must be at least 24 characters")
	}
	if s.Address != "" {
		if _, err := netip.ParseAddr(s.Address); err != nil {
			return fmt.Errorf("invalid address %q", s.Address)
		}
	}
	return nil
}

// Status is the latest scan.
type Status struct {
	Server   string    `json:"server,omitempty"`
	LastScan time.Time `json:"lastScan,omitzero"`
	// OK says that the report reached the server.
	OK bool `json:"ok"`
	// Error is the error if the scan or the upload failed.
	Error string `json:"error,omitempty"`
}

// Outcomes of a scan, from the tool's exit codes: 0 no failures, 1 checks
// that are not met (a successful scan), 2 a usage or tool error, 3 the
// report did not reach the server.
const (
	exitFindings     = 1
	exitUploadFailed = 3
)

// Runner runs the scans.
type Runner struct {
	// StateDir holds settings, key file, unpacked tool and reports.
	StateDir string
	// Interval is the time between scans, by default one day.
	Interval time.Duration
	// Timeout is the longest time for one scan, by default one hour.
	Timeout time.Duration
	Log     *slog.Logger
	// HostsFile is /etc/hosts on machines where Settings.Address is used
	// for the server's name. Empty leaves name lookup alone.
	HostsFile string
	// Command overrides how the tool is started, for tests.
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

// InstallTool unpacks the tool from the zip file if it changed since last time.
// The top directory of the archive is removed if everything is under it (as in
// GitHub's archives).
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
	r.log().Info("the CCCP tool unpacked", "sha256", sum)
	return nil
}

// ToolSHA256 is the checksum of the unpacked tool, or empty.
func (r *Runner) ToolSHA256() string {
	b, _ := os.ReadFile(filepath.Join(r.StateDir, toolSumFile))
	return strings.TrimSpace(string(b))
}

// Configure saves the settings and starts a scan if they changed.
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

// hostsMarker marks the line Runner puts in the hosts file.
const hostsMarker = "# emergencycompany cccp"

// SetHostsEntry puts "addr name" in the hosts file and replaces an earlier
// line from Runner.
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

// Kick starts a scan as soon as possible.
func (r *Runner) Kick() {
	r.init()
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// Configured says whether settings exist.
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

// Status returns the latest scan.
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

// Run scans when settings exist and the latest scan is older than the
// interval, or right after Kick. A failed attempt is retried after
// an hour (or the interval, if that is shorter).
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

// Scan runs a scan now and sends the report and the SBOM to the server.
func (r *Runner) Scan(ctx context.Context) Status {
	s, err := r.settings()
	st := Status{Server: s.Server, LastScan: time.Now().UTC()}
	if err == nil {
		err = r.scan(ctx, s)
	}
	if err != nil {
		st.Error = err.Error()
		r.log().Warn("the CCCP scan failed", "server", s.Server, "error", err)
	} else {
		st.OK = true
		r.log().Info("the CCCP report sent", "server", s.Server)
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
		return errors.New("the CCCP tool is not installed")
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
		// CCCP gives it to curl or wget (Mac and Linux). On Windows the CA is
		// in the computer's certificate store since enrolment.
		cmd.Env = append(cmd.Env, "WINCOMPLIANCE_CA_FILE="+filepath.Join(r.StateDir, "ca.crt"))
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
		return fmt.Errorf("the report did not reach %s: %s", s.Server, lastLines(out, 3))
	case ctx.Err() != nil:
		return fmt.Errorf("the scan took too long: %w", ctx.Err())
	default:
		return fmt.Errorf("the scan failed (%v): %s", err, lastLines(out, 3))
	}
}

// Command starts the tool: Windows PowerShell on Windows, otherwise sh.
func Command(ctx context.Context, tool string, args []string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		return exec.CommandContext(ctx, ps, append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
			"-File", filepath.Join(tool, "wincompliance.ps1")}, args...)...)
	}
	return exec.CommandContext(ctx, "/bin/sh", append([]string{filepath.Join(tool, "unix", "wincompliance.sh")}, args...)...)
}

// pruneReports keeps the keep newest files.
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

// unzip unpacks src into dst and removes a common top directory.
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
			return fmt.Errorf("invalid name in the archive: %q", f.Name)
		}
		if !f.Mode().IsRegular() {
			continue // links and the like are not needed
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

// commonTop is "dir/" if all files are under the same top directory.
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

// DefaultToolZip is the CCCP tool on the USB image.
const DefaultToolZip = "/usr/lib/emergencycompany/cccp/wincompliance-tool.zip"

// StartLocal starts scanning on the conductor or a host: the tool is unpacked
// from toolZip, the server's name is put in /etc/hosts and the scans run in
// the background until ctx ends. Without the tool (outside the USB image, for
// example in the demos) only the settings are saved and nothing is scanned.
func StartLocal(ctx context.Context, stateDir, toolZip string, log *slog.Logger) *Runner {
	r := &Runner{StateDir: stateDir, Log: log}
	if _, err := os.Stat(toolZip); err != nil {
		r.log().Info("the CCCP tool is missing, the machine does not audit itself", "tool", toolZip)
		return r
	}
	if err := r.InstallTool(toolZip); err != nil {
		r.log().Warn("the CCCP tool could not be unpacked", "error", err)
		return r
	}
	r.HostsFile = "/etc/hosts"
	go r.Run(ctx)
	return r
}
