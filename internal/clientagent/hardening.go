package clientagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// Hardening (ADR 0016) runs again this often even if the script has not
// changed, so that local changes are corrected.
const (
	hardenEvery      = 24 * time.Hour
	hardenRetryAfter = time.Hour
	hardenTimeout    = 20 * time.Minute
	hardenStateFile  = "harda.json"
)

// ScriptRunner runs a hardening script as SYSTEM or root and gives its
// error output. Systems that lack it are not hardened.
type ScriptRunner interface {
	RunScript(ctx context.Context, file string) (stderr string, err error)
}

// runScript is the default: PowerShell on Windows, sh otherwise.
func runScript(ctx context.Context, file string) (string, error) {
	var cmd *exec.Cmd
	if strings.HasSuffix(file, ".ps1") {
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file)
	} else {
		cmd = exec.CommandContext(ctx, "/bin/sh", file)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	return strings.TrimSpace(stderr.String()), err
}

func (a *Agent) hardenState() clientapi.HardeningResult {
	var r clientapi.HardeningResult
	if b, err := os.ReadFile(filepath.Join(a.Dir, hardenStateFile)); err == nil {
		_ = json.Unmarshal(b, &r)
	}
	return r
}

// hardenDue says whether the script should run now.
func hardenDue(last clientapi.HardeningResult, h *clientapi.Hardening, now time.Time) bool {
	switch {
	case last.SHA256 != h.SHA256:
		return true
	case last.Error != "":
		return now.Sub(last.Applied) >= hardenRetryAfter
	default:
		return now.Sub(last.Applied) >= hardenEvery
	}
}

// harden runs the hardening script if it is time and saves the result, which
// is reported at the next check-in.
func (a *Agent) harden(ctx context.Context, h *clientapi.Hardening) {
	if h == nil {
		return
	}
	r, ok := a.Sys.(ScriptRunner)
	if !ok {
		return
	}
	if !hardenDue(a.hardenState(), h, time.Now()) {
		return
	}
	res := clientapi.HardeningResult{SHA256: h.SHA256, Applied: time.Now().UTC()}
	if err := a.runHardening(ctx, r, h); err != nil {
		res.Error = err.Error()
		a.fail("hardening: %v", err)
	} else {
		a.log().Info("the computer is hardened", "script", h.Name, "sha256", h.SHA256)
	}
	b, _ := json.Marshal(res)
	if err := os.WriteFile(filepath.Join(a.Dir, hardenStateFile), b, 0o600); err != nil {
		a.fail("hardening: save the result: %v", err)
	}
}

func (a *Agent) runHardening(ctx context.Context, r ScriptRunner, h *clientapi.Hardening) error {
	sum := sha256.Sum256([]byte(h.Script))
	if hex.EncodeToString(sum[:]) != h.SHA256 {
		return errors.New("the script's SHA-256 does not match")
	}
	if h.Name != filepath.Base(h.Name) || (filepath.Ext(h.Name) != ".ps1" && filepath.Ext(h.Name) != ".sh") {
		return fmt.Errorf("invalid script name %q", h.Name)
	}
	file := filepath.Join(a.Dir, h.Name)
	if err := os.WriteFile(file, []byte(h.Script), 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, hardenTimeout)
	defer cancel()
	stderr, err := r.RunScript(ctx, file)
	if err != nil {
		if len(stderr) > 2000 {
			stderr = stderr[:2000]
		}
		if stderr != "" {
			return fmt.Errorf("%v: %s", err, stderr)
		}
		return err
	}
	return nil
}

// lastHardening gives the latest result to the report.
func (a *Agent) lastHardening() *clientapi.HardeningResult {
	r := a.hardenState()
	if r.SHA256 == "" {
		return nil
	}
	return &r
}

// RunScript runs the hardening script. In tests (Root set) nothing runs.
func (u *Unix) RunScript(ctx context.Context, file string) (string, error) {
	if u.Root != "" {
		return "", nil
	}
	return runScript(ctx, file)
}

// RunScript runs no script on a simulated computer, but remembers which one
// would have run.
func (s *Simulated) RunScript(_ context.Context, file string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	st.Hardened = filepath.Base(file)
	return "", s.save(st)
}
