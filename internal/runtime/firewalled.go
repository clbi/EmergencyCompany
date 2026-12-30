package runtime

import (
	"context"
	"fmt"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/oldnames"
)

// Firewall is the host's firewall (hostfw), which should know which ports
// the workloads need (ADR 0016).
type Firewall interface {
	Set(ctx context.Context, w agentapi.Workload) error
	Remove(ctx context.Context, name string) error
}

// Firewalled keeps the host's firewall in step with the workloads. The ports
// are opened before the workload is started and closed when it is removed.
type Firewalled struct {
	Runtime
	FW Firewall
}

// Apply implementerar Runtime.
func (f Firewalled) Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	if err := f.FW.Set(ctx, w); err != nil {
		return agentapi.WorkloadStatus{}, fmt.Errorf("the host firewall: %w", err)
	}
	st, err := f.Runtime.Apply(ctx, w)
	if err != nil {
		return st, err
	}
	// The workload has taken over from the one with its old name (ADR 0053).
	if old := oldnames.WorkloadBefore(w.Name); old != "" {
		if err := f.FW.Remove(ctx, old); err != nil {
			return st, fmt.Errorf("the host firewall: %w", err)
		}
	}
	return st, nil
}

// Remove implementerar Runtime.
func (f Firewalled) Remove(ctx context.Context, name string) error {
	if err := f.Runtime.Remove(ctx, name); err != nil {
		return err
	}
	return f.FW.Remove(ctx, name)
}

// Logs passes on to the inner runtime.
func (f Firewalled) Logs(ctx context.Context, name string, lines int) (string, error) {
	lr, ok := f.Runtime.(LogReader)
	if !ok {
		return "", ErrNoLogs
	}
	return lr.Logs(ctx, name, lines)
}

// Restart passes on to the inner runtime. The ports are the same as before.
func (f Firewalled) Restart(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	rs, ok := f.Runtime.(Restarter)
	if !ok {
		return agentapi.WorkloadStatus{}, fmt.Errorf("the workload %q cannot be recreated", name)
	}
	return rs.Restart(ctx, name)
}

// Update passes on to the inner runtime.
func (f Firewalled) Update(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	up, ok := f.Runtime.(Updater)
	if !ok {
		return agentapi.WorkloadStatus{}, fmt.Errorf("the workload %q has no image to pull", name)
	}
	return up.Update(ctx, name)
}

// PurgeData passes on to the inner runtime.
func (f Firewalled) PurgeData(ctx context.Context, name string) error {
	p, ok := f.Runtime.(DataPurger)
	if !ok {
		return nil
	}
	return p.PurgeData(ctx, name)
}
