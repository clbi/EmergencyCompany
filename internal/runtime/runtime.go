// Package runtime runs workloads on a host: containers via Podman (or
// Docker, which has the same command line) and VMs via libvirt.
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

// Prefix is put before all names so that the host agent only touches its own workloads.
const Prefix = "ec-"

// ErrNotFound means that the workload does not exist.
var ErrNotFound = errors.New("the workload does not exist")

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// ValidateName checks a workload name.
func ValidateName(name string) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("invalid name %q: use a–z, 0–9 and hyphens", name)
	}
	return nil
}

// Runtime runs one kind of workload.
type Runtime interface {
	Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error)
	Get(ctx context.Context, name string) (agentapi.WorkloadStatus, error)
	List(ctx context.Context) ([]agentapi.WorkloadStatus, error)
	Remove(ctx context.Context, name string) error
}

// Restarter is a runtime that can recreate a workload with the newest
// image (ADR 0021).
type Restarter interface {
	Restart(ctx context.Context, name string) (agentapi.WorkloadStatus, error)
}

// Updater is a runtime that can pull a workload's image again and recreate the
// workload with it, without waiting for the maintenance window.
type Updater interface {
	Update(ctx context.Context, name string) (agentapi.WorkloadStatus, error)
}

// LogReader is a runtime that can show a workload's latest log lines.
type LogReader interface {
	Logs(ctx context.Context, name string, lines int) (string, error)
}

// DataPurger is a runtime that can delete the data a removed workload left
// behind. Remove keeps the data; a service that has moved to another host keeps it
// on the old host for 30 days before the conductor purges it (ADR 0024).
type DataPurger interface {
	PurgeData(ctx context.Context, name string) error
}

// ErrNoLogs means that the workload has no log to show (for
// example a VM, whose log is in its own console).
var ErrNoLogs = errors.New("the workload has no log on the host")

// MaxLogLines is the largest number of lines Logs shows.
const MaxLogLines = 500

// Runner runs a command and returns stdout. Replaceable in tests.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Exec runs commands for real.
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

// specHash gives a short hash of the specification, which is saved as a label so that
// a changed specification makes the container be recreated.
func specHash(w agentapi.Workload) string {
	// A new registry token does not change what runs.
	w.RegistryAuth = nil
	b, _ := json.Marshal(w)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// Multi passes on to the right runtime depending on the kind.
type Multi map[agentapi.Kind]Runtime

func (m Multi) pick(k agentapi.Kind) (Runtime, error) {
	r, ok := m[k]
	if !ok {
		return nil, fmt.Errorf("the host cannot run workloads of the type %q", k)
	}
	return r, nil
}

// Apply implementerar Runtime.
func (m Multi) Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	if err := ValidateName(w.Name); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	// A name may only exist in one runtime.
	for k, r := range m {
		if k == w.Kind {
			continue
		}
		if _, err := r.Get(ctx, w.Name); err == nil {
			return agentapi.WorkloadStatus{}, fmt.Errorf("the name %q is already used by a workload of the type %q", w.Name, k)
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

// Logs gives the workload's latest log lines, if its runtime has logs.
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

// Restart implements Restarter for the runtimes that can.
func (m Multi) Restart(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	for _, r := range m {
		if _, err := r.Get(ctx, name); err != nil {
			continue
		}
		rs, ok := r.(Restarter)
		if !ok {
			return agentapi.WorkloadStatus{}, fmt.Errorf("the workload %q cannot be recreated", name)
		}
		return rs.Restart(ctx, name)
	}
	return agentapi.WorkloadStatus{}, ErrNotFound
}

// Update implements Updater for the runtimes that can.
func (m Multi) Update(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	for _, r := range m {
		if _, err := r.Get(ctx, name); err != nil {
			continue
		}
		up, ok := r.(Updater)
		if !ok {
			return agentapi.WorkloadStatus{}, fmt.Errorf("the workload %q has no image to pull", name)
		}
		return up.Update(ctx, name)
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

// PurgeData implements DataPurger. It refuses while the workload exists on any runtime.
func (m Multi) PurgeData(ctx context.Context, name string) error {
	for _, r := range m {
		if _, err := r.Get(ctx, name); err == nil {
			return fmt.Errorf("the workload %q still exists; remove it first", name)
		}
	}
	for _, r := range m {
		if p, ok := r.(DataPurger); ok {
			if err := p.PurgeData(ctx, name); err != nil {
				return err
			}
		}
	}
	return nil
}
