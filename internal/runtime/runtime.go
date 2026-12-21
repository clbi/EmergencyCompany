// Package runtime kör arbetslaster på en värd: containrar via Podman (eller
// Docker, som har samma kommandorad) och VM:ar via libvirt.
package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// Prefix sätts före alla namn så att värdagenten bara rör sina egna arbetslaster.
const Prefix = "ec-"

// ErrNotFound betyder att arbetslasten inte finns.
var ErrNotFound = errors.New("arbetslasten finns inte")

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// ValidateName kontrollerar ett arbetslastnamn.
func ValidateName(name string) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("ogiltigt namn %q: använd a–z, 0–9 och bindestreck", name)
	}
	return nil
}

// Runtime kör en sorts arbetslast.
type Runtime interface {
	Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error)
	Get(ctx context.Context, name string) (agentapi.WorkloadStatus, error)
	List(ctx context.Context) ([]agentapi.WorkloadStatus, error)
	Remove(ctx context.Context, name string) error
}

// Restarter är en runtime som kan skapa om en arbetslast med nyaste
// avbilden (ADR 0021).
type Restarter interface {
	Restart(ctx context.Context, name string) (agentapi.WorkloadStatus, error)
}

// LogReader är en runtime som kan visa en arbetslasts senaste loggrader.
type LogReader interface {
	Logs(ctx context.Context, name string, lines int) (string, error)
}

// ErrNoLogs betyder att arbetslasten inte har någon logg att visa (till
// exempel en VM, vars logg finns i dess egen konsol).
var ErrNoLogs = errors.New("arbetslasten har ingen logg på värden")

// MaxLogLines är det största antalet rader Logs visar.
const MaxLogLines = 500

// Runner kör ett kommando och returnerar stdout. Utbytbar i tester.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Exec kör kommandon på riktigt.
func Exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.Bytes(), fmt.Errorf("%s %s: %s", name, args[0], msg)
	}
	return stdout.Bytes(), nil
}

// specHash ger en kort hash av specifikationen, som sparas som etikett så att
// en ändrad specifikation gör att containern skapas om.
func specHash(w agentapi.Workload) string {
	b, _ := json.Marshal(w)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// Multi skickar vidare till rätt runtime beroende på typ.
type Multi map[agentapi.Kind]Runtime

func (m Multi) pick(k agentapi.Kind) (Runtime, error) {
	r, ok := m[k]
	if !ok {
		return nil, fmt.Errorf("värden kan inte köra arbetslaster av typen %q", k)
	}
	return r, nil
}

// Apply implementerar Runtime.
func (m Multi) Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	if err := ValidateName(w.Name); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	// Ett namn får bara finnas i en runtime.
	for k, r := range m {
		if k == w.Kind {
			continue
		}
		if _, err := r.Get(ctx, w.Name); err == nil {
			return agentapi.WorkloadStatus{}, fmt.Errorf("namnet %q används redan av en arbetslast av typen %q", w.Name, k)
		}
	}
	r, err := m.pick(w.Kind)
	if err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	return r.Apply(ctx, w)
}

// Get implementerar Runtime.
func (m Multi) Get(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	for _, r := range m {
		if s, err := r.Get(ctx, name); err == nil {
			return s, nil
		} else if !errors.Is(err, ErrNotFound) {
			return s, err
		}
	}
	return agentapi.WorkloadStatus{}, ErrNotFound
}

// List implementerar Runtime.
func (m Multi) List(ctx context.Context) ([]agentapi.WorkloadStatus, error) {
	var out []agentapi.WorkloadStatus
	for _, r := range m {
		l, err := r.List(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, nil
}

// Logs ger arbetslastens senaste loggrader, om dess runtime har loggar.
func (m Multi) Logs(ctx context.Context, name string, lines int) (string, error) {
	for _, r := range m {
		if _, err := r.Get(ctx, name); err != nil {
			continue
		}
		lr, ok := r.(LogReader)
		if !ok {
			return "", ErrNoLogs
		}
		return lr.Logs(ctx, name, lines)
	}
	return "", ErrNotFound
}

// Restart implementerar Restarter för de runtimes som kan.
func (m Multi) Restart(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	for _, r := range m {
		if _, err := r.Get(ctx, name); err != nil {
			continue
		}
		rs, ok := r.(Restarter)
		if !ok {
			return agentapi.WorkloadStatus{}, fmt.Errorf("arbetslasten %q kan inte skapas om", name)
		}
		return rs.Restart(ctx, name)
	}
	return agentapi.WorkloadStatus{}, ErrNotFound
}

// Remove implementerar Runtime.
func (m Multi) Remove(ctx context.Context, name string) error {
	for _, r := range m {
		err := r.Remove(ctx, name)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return ErrNotFound
}
