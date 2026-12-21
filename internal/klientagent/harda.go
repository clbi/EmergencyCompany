package klientagent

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

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// Härdningen (ADR 0016) körs igen så här ofta även om skriptet inte har
// ändrats, så att lokala ändringar rättas till.
const (
	hardenEvery      = 24 * time.Hour
	hardenRetryAfter = time.Hour
	hardenTimeout    = 20 * time.Minute
	hardenStateFile  = "harda.json"
)

// ScriptRunner kör ett härdningsskript som SYSTEM eller root och ger dess
// felutskrift. System som saknar den härdas inte.
type ScriptRunner interface {
	RunScript(ctx context.Context, file string) (stderr string, err error)
}

// runScript är standardsättet: PowerShell på Windows, sh annars.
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

func (a *Agent) hardenState() klientapi.HardeningResult {
	var r klientapi.HardeningResult
	if b, err := os.ReadFile(filepath.Join(a.Dir, hardenStateFile)); err == nil {
		_ = json.Unmarshal(b, &r)
	}
	return r
}

// hardenDue säger om skriptet ska köras nu.
func hardenDue(last klientapi.HardeningResult, h *klientapi.Hardening, now time.Time) bool {
	switch {
	case last.SHA256 != h.SHA256:
		return true
	case last.Error != "":
		return now.Sub(last.Applied) >= hardenRetryAfter
	default:
		return now.Sub(last.Applied) >= hardenEvery
	}
}

// harden kör härdningsskriptet om det är dags och sparar resultatet, som
// rapporteras vid nästa incheckning.
func (a *Agent) harden(ctx context.Context, h *klientapi.Hardening) {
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
	res := klientapi.HardeningResult{SHA256: h.SHA256, Applied: time.Now().UTC()}
	if err := a.runHardening(ctx, r, h); err != nil {
		res.Error = err.Error()
		a.fail("härdning: %v", err)
	} else {
		a.log().Info("the computer is hardened", "script", h.Name, "sha256", h.SHA256)
	}
	b, _ := json.Marshal(res)
	if err := os.WriteFile(filepath.Join(a.Dir, hardenStateFile), b, 0o600); err != nil {
		a.fail("härdning: spara resultatet: %v", err)
	}
}

func (a *Agent) runHardening(ctx context.Context, r ScriptRunner, h *klientapi.Hardening) error {
	sum := sha256.Sum256([]byte(h.Script))
	if hex.EncodeToString(sum[:]) != h.SHA256 {
		return errors.New("skriptets SHA-256 stämmer inte")
	}
	if h.Name != filepath.Base(h.Name) || (filepath.Ext(h.Name) != ".ps1" && filepath.Ext(h.Name) != ".sh") {
		return fmt.Errorf("ogiltigt skriptnamn %q", h.Name)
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

// lastHardening ger senaste resultatet till rapporten.
func (a *Agent) lastHardening() *klientapi.HardeningResult {
	r := a.hardenState()
	if r.SHA256 == "" {
		return nil
	}
	return &r
}

// RunScript kör härdningsskriptet. I tester (Root satt) körs inget.
func (u *Unix) RunScript(ctx context.Context, file string) (string, error) {
	if u.Root != "" {
		return "", nil
	}
	return runScript(ctx, file)
}

// RunScript kör inget skript på en simulerad dator, men minns vilket som
// skulle ha körts.
func (s *Simulated) RunScript(_ context.Context, file string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	st.Hardened = filepath.Base(file)
	return "", s.save(st)
}
